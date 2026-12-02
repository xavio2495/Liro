// The checks the sponsor makes BEFORE it queues an anchor (SPEC-SERVICES §4). None needs a user key: it reads the signed
// envelope and the chain. The contract does not check the manifest signature, so a sponsor that skipped this would pay to
// anchor anything; readers still verify everything themselves, but junk costs gas, so it is refused here.
//
// What is checked: the envelope is canonical; it is for this chain and contract; the request's ids match it; the docId
// derivation holds; the ML-DSA signature verifies under the signer's key; the signer holds UPLOADER in the room (or the
// room is an anonymous drop and the signer is a bare key); the sponsor itself holds RELAYER there; and the epoch follows
// the chain's record. What is NOT checked: vouchers (the queue's per-client and daily limits apply instead).
import { v2 } from "@liro/envelope";
import { ApiError, type ClientId } from "@liro/service-kit";

type ManifestV2 = ReturnType<typeof v2.decodeManifest>;

import type { AnchorOp, AnchorPrecheck } from "./anchor.js";

export const ROLE_UPLOADER = 1;
export const ROLE_RELAYER = 8;
export const ROOM_FLAG_ANON_DROP = 32;
const ROOM_FLAG_MIGRATED = 1 << 14;
const ROOM_FLAG_PAUSED = 1 << 15;
const DOC_RETIRED = 2;
const MAX_ENVELOPE_BYTES = 1024 * 1024;

/** The chain reads the precheck needs (the gateway's ChainReader satisfies it). */
export interface AnchorChain {
  /** status 0 means no such document; manifestHash is 64 lowercase hex. */
  getDocument(
    roomId: string,
    docId: string,
  ): Promise<{ status: number; epoch: bigint; manifestHash: string }>;
  /** Role bits of an account (0x + 40 hex) in a room. */
  roleOf(roomId: string, account: string): Promise<number>;
  getRoomFlags(roomId: string): Promise<number>;
  /** The room's admin (0x…), for a voucher issued by it; null for no such room. */
  getRoom?(roomId: string): Promise<{ admin: string } | null>;
}

/** What a valid voucher gives the request: its counter key (issuer and voucherId) and the budget it carries. */
export interface VoucherInfo {
  issuer: string;
  /** True when the issuer was not named by the operator (the service-wide ceiling for such vouchers applies). */
  open: boolean;
  key: string;
  maxOps: number;
  expiresAt: number;
}

export interface PrecheckOptions {
  chain: AnchorChain;
  /** The chain and contract this sponsor serves (a manifest for another one is refused). */
  expected: { chainId: string; evmChainId: number; contract: string };
  /** The sponsor's own EVM address (0x…): it must hold RELAYER in the room. */
  relayer: string;
  /** The ML-DSA public key registered for a qor1 account, or null. Kinds 1 and 2 only. */
  signerKey(account: string): Promise<Uint8Array | null>;
  /** The 0x… 20-byte address of a qor1 account. */
  evmOf(account: string): string;
  /** Admission for anonymous (bare key) signers in a drop room, e.g. proof of work. Absent: they are refused. */
  admitAnonymous?(body: Record<string, unknown>, client: ClientId): void;
  /** Issuers whose vouchers are honoured (qor1…); absent: any room admin or uploader. A voucher spends THIS service's resources. */
  voucherIssuers?: ReadonlySet<string>;
  /** Without a named list, vouchers of any room admin or uploader are taken only when this is true (default true; production sets it explicitly). */
  voucherOpen?: boolean;
  /** The checker's clock in Unix seconds (default: the system's). */
  now?: () => number;
  /** Gives back what `admitAnonymous` spent when the request is refused after it (or queues nothing new). */
  releaseAnonymous?(body: unknown): void;
}

const B64URL = /^[A-Za-z0-9_-]+$/;
const HEX32 = /^[0-9a-f]{64}$/;
const KEYS = new Set(["envelope", "roomId", "docId", "epoch", "voucher", "pow"]);

function b64urlDecode(s: string): Uint8Array {
  if (!B64URL.test(s)) throw new ApiError("BAD_REQUEST", "envelope is not base64url");
  return new Uint8Array(Buffer.from(s, "base64url"));
}

const bad = (m: string) => new ApiError("BAD_REQUEST", m);
const unavailable = () => new ApiError("UNAVAILABLE", "the chain cannot be read right now", 30);
const swallow = async <T>(p: Promise<T>): Promise<T> =>
  p.catch(() => Promise.reject(unavailable()));

export class EnvelopePrecheck implements AnchorPrecheck {
  constructor(private readonly o: PrecheckOptions) {}

  release(body: unknown): void {
    this.o.releaseAnonymous?.(body);
  }

  /** The voucher the request for this op presented, once it checked out (the queue counts its operations). */
  private readonly vouchers = new WeakMap<AnchorOp, VoucherInfo>();
  voucherOf(op: AnchorOp): VoucherInfo | undefined {
    return this.vouchers.get(op);
  }

  /**
   * A room-signed budget (SPEC-SERVICES §4): the issuer must be the room's admin or an uploader NOW, its signature must verify
   * under its registered key, and it must be for this room and unexpired. The counter is the queue's, keyed by issuer and
   * voucherId (so one issuer cannot use up another's voucher by reusing its id).
   */
  private async checkVoucher(raw: unknown, roomId: string): Promise<VoucherInfo> {
    if (typeof raw !== "string" || raw.length > 12_000 || !B64URL.test(raw))
      throw bad("voucher must be a base64url string within the size limit");
    const bytes = new Uint8Array(Buffer.from(raw, "base64url"));
    let issuer: string;
    try {
      issuer = v2.decodeVoucher(bytes).issuer;
    } catch {
      throw new ApiError("FORBIDDEN", "the voucher is not valid: malformed");
    }
    if (!this.o.voucherIssuers && this.o.voucherOpen === false)
      throw new ApiError("FORBIDDEN", "this sponsor does not take vouchers");
    if (this.o.voucherIssuers && !this.o.voucherIssuers.has(issuer))
      throw new ApiError("FORBIDDEN", "this sponsor does not honour that issuer's vouchers");
    const key = await swallow(this.o.signerKey(issuer));
    if (!key) throw new ApiError("FORBIDDEN", "the voucher's issuer has no registered key");
    const now = BigInt(this.o.now ? this.o.now() : Math.floor(Date.now() / 1000));
    const verdict = v2.verifyVoucher({
      voucher: bytes,
      issuerPublicKey: key,
      roomId: v2.fromHex(roomId),
      now,
    });
    if (!verdict.ok) throw new ApiError("FORBIDDEN", `the voucher is not valid: ${verdict.reason}`);
    const evm = this.o.evmOf(issuer).toLowerCase();
    const [roles, room] = await swallow(
      Promise.all([
        this.o.chain.roleOf(roomId, evm),
        this.o.chain.getRoom ? this.o.chain.getRoom(roomId) : Promise.resolve(null),
      ]),
    );
    if ((roles & ROLE_UPLOADER) === 0 && room?.admin.toLowerCase() !== evm)
      throw new ApiError(
        "FORBIDDEN",
        "the voucher's issuer is not the admin or an uploader of this room",
      );
    const v = verdict.voucher;
    return {
      issuer,
      open: this.o.voucherIssuers === undefined,
      key: `${issuer}:${Buffer.from(v.voucherId).toString("hex")}`,
      maxOps: v.maxOps,
      expiresAt: Number(v.expiresAt),
    };
  }

  async check(body: unknown, client: ClientId): Promise<AnchorOp> {
    const ctx = { admitted: false };
    try {
      return await this.checkInner(body, client, ctx);
    } catch (e) {
      // The work is given back only when the refusal is not the sender's doing: our own chain trouble (UNAVAILABLE) or a state
      // that moved (CONFLICT: the epoch order, a room paused). An honest client never gets FORBIDDEN or BAD_REQUEST, so work
      // spent on those stays spent, and one solved challenge cannot be reused for a stream of refused requests.
      if (
        ctx.admitted &&
        e instanceof ApiError &&
        (e.code === "CONFLICT" || e.code === "UNAVAILABLE")
      )
        this.o.releaseAnonymous?.(body);
      throw e;
    }
  }

  private async checkInner(
    body: unknown,
    client: ClientId,
    ctx: { admitted: boolean },
  ): Promise<AnchorOp> {
    if (typeof body !== "object" || body === null || Array.isArray(body)) {
      throw bad("request must be an object");
    }
    const req = body as Record<string, unknown>;
    for (const k of Object.keys(req)) if (!KEYS.has(k)) throw bad(`unknown field "${k}"`);
    if (
      typeof req.envelope !== "string" ||
      req.envelope.length > Math.ceil((MAX_ENVELOPE_BYTES * 4) / 3)
    ) {
      throw bad("envelope must be a base64url string within the size limit");
    }
    for (const k of ["roomId", "docId"] as const) {
      if (typeof req[k] !== "string" || !HEX32.test(req[k] as string)) {
        throw bad(`${k} must be 64 lowercase hex characters`);
      }
    }
    const envelopeBytes = b64urlDecode(req.envelope);

    let manifest: ManifestV2;
    let manifestBytes: Uint8Array;
    let signature: Uint8Array;
    try {
      const env = v2.decodeEnvelopeV2(envelopeBytes);
      manifestBytes = env.manifestBytes;
      signature = env.signature;
      manifest = v2.decodeManifest(manifestBytes);
    } catch {
      throw bad("the envelope is not in its canonical form");
    }
    const manifestHash = v2.manifestHashOfBytes(manifestBytes);
    const roomId = v2.toHex(manifest.roomId);
    const { expected } = this.o;

    if (
      manifest.chainId !== expected.chainId ||
      manifest.evmChainId !== BigInt(expected.evmChainId) ||
      `0x${v2.toHex(manifest.contract)}` !== expected.contract.toLowerCase()
    ) {
      throw bad("the document is for another chain or contract");
    }
    if (roomId !== req.roomId) throw bad("roomId does not match the envelope");
    if (req.epoch !== undefined && String(req.epoch) !== manifest.epoch.toString()) {
      throw bad("epoch does not match the envelope");
    }
    // the docId: derived at epoch 0, carried in the manifest afterwards
    const docId =
      manifest.epoch === 0n
        ? v2.toHex(v2.docIdEpoch0(manifest.roomId, manifestHash))
        : v2.toHex(manifest.docIdField);
    if (docId !== req.docId) throw bad("docId does not match the envelope");

    // the signature, under the key the signer reference names
    const ref = manifest.signer;
    let publicKey: Uint8Array | null;
    if (ref.kind === 3) publicKey = ref.publicKey;
    else publicKey = await swallow(this.o.signerKey(ref.account));
    if (!publicKey) throw new ApiError("FORBIDDEN", "the signer has no registered ML-DSA key");
    if (!v2.verifyManifestSignature(publicKey, manifestBytes, signature)) {
      throw new ApiError("FORBIDDEN", "the manifest signature does not verify");
    }

    // roles
    const [relayerRoles, flags] = await swallow(
      Promise.all([this.o.chain.roleOf(roomId, this.o.relayer), this.o.chain.getRoomFlags(roomId)]),
    );
    if ((relayerRoles & ROLE_RELAYER) === 0) {
      throw new ApiError("FORBIDDEN", "this sponsor is not the relayer for that room");
    }
    // the contract reverts both of these: say no here, for free, instead of spending a queue slot and a simulation
    if (flags & ROOM_FLAG_PAUSED) throw new ApiError("CONFLICT", "that room is paused");
    if (flags & ROOM_FLAG_MIGRATED)
      throw new ApiError("CONFLICT", "that room has moved to a newer contract");
    // a voucher is a budget the room pays: checked once, whoever signs the manifest
    const voucher =
      req.voucher === undefined ? undefined : await this.checkVoucher(req.voucher, roomId);
    if (ref.kind === 3) {
      if ((flags & ROOM_FLAG_ANON_DROP) === 0 || !this.o.admitAnonymous) {
        throw new ApiError("FORBIDDEN", "this room does not accept anonymous uploads");
      }
      // An anonymous drop is ONE version: a bare key has no account to tie a later version to, so anyone who paid the proof of
      // work could anchor "epoch 1" over a stranger's drop and make the real one unreachable (the gateway serves only the current
      // epoch). Whoever wants to change a document signs as an account.
      if (manifest.epoch !== 0n)
        throw new ApiError(
          "FORBIDDEN",
          "an anonymous drop cannot be changed: sign as an account to update it",
        );
      // the room's own voucher stands in for the proof of work: it is the room paying for this drop
      if (!voucher) {
        this.o.admitAnonymous(req, client);
        ctx.admitted = true;
      }
    } else {
      const roles = await swallow(this.o.chain.roleOf(roomId, this.o.evmOf(ref.account)));
      if ((roles & ROLE_UPLOADER) === 0) {
        throw new ApiError("FORBIDDEN", "the signer is not an uploader in that room");
      }
    }

    // epoch order against the chain's record
    const rec = await swallow(this.o.chain.getDocument(roomId, docId));
    const hash = v2.toHex(manifestHash);
    const prev = v2.toHex(manifest.prevManifestHash);
    const state = rec.status & 0x0f; // the high bits are flags (RELAYED in a policy room)
    if (state === DOC_RETIRED) throw new ApiError("CONFLICT", "that document is retired");
    if (state === 0) {
      if (manifest.epoch !== 0n)
        throw new ApiError("CONFLICT", "that document has no earlier epoch on chain");
    } else if (rec.epoch === manifest.epoch && rec.manifestHash === hash) {
      // already anchored: let it through, the queue recognises it as done
    } else if (manifest.epoch !== rec.epoch + 1n) {
      throw new ApiError("CONFLICT", `the next epoch is ${rec.epoch + 1n}`);
    } else if (prev !== rec.manifestHash) {
      throw new ApiError("CONFLICT", "prevManifestHash does not match the anchored epoch");
    }

    const op: AnchorOp = {
      roomId,
      docId,
      epoch: manifest.epoch.toString(),
      manifestHash: hash,
      prevManifestHash: prev,
      formatVersion: 2,
      memberRoot: v2.toHex(manifest.memberRoot),
    };
    if (voucher) this.vouchers.set(op, voucher);
    return op;
  }
}
