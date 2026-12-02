// The chain-gated access policy (SPEC-SERVICES §2.4). A fetch token alone is not enough for a member or a link: the gateway
// also asks the chain whether this person may still read this version of the document, and a revocation takes effect at the
// next mint. What it checks, in this order:
//   - the blob is part of an anchored document (a registration the chain agreed with);
//   - the document is not retired, the room is neither paused nor moved to another contract;
//   - the version is the CURRENT one (a replaced version stays out of reach: the re-keyed body is a new blob);
//   - the person's leaf is in that version's member list, and has not been revoked;
//   - for a link, the link has not expired.
// Any chain read that fails refuses the request (503): never a mint on a guess. The leaf is the only thing a requester
// discloses, and it is a salted commitment: the gateway cannot tell members apart by it. The leaf's own expiry is hidden in
// that commitment, so it is enforced by clients and the contract's attestAccess, not here (stated, not papered over).
import {
  decodeEnvelopeV2,
  decodeManifest,
  LEAF_KIND,
  leafHash,
  linkCommit,
  manifestHashOfBytes,
} from "@liro/envelope/pure";
import { ApiError, type Clock } from "@liro/service-kit";
import type { ReceiptBundle } from "./api.js";
import { type ChainReader, docState, ROOM_FLAG } from "./chain.js";
import type { AccessPolicy } from "./policy.js";
import type { ReceiptForwarder } from "./receipt-forwarder.js";
import type { ReceiptGate } from "./receipt-gate.js";
import type { BlobStorage } from "./storage/types.js";
import type { DocRow, GatewayStore } from "./store.js";

const HEX32 = /^[0-9a-f]{64}$/;
const LINK_ID = /^[0-9a-f]{32}$/;
const MAX_ENVELOPE_READ = 9 * 1024 * 1024;

export interface ChainGatedOptions {
  store: GatewayStore;
  storage: Pick<BlobStorage, "read">;
  chain: ChainReader;
  clock: Clock;
  /** Versions whose member lists are kept decoded (they never change once anchored). */
  cacheSize?: number;
  /** In a room that requires receipts a member's request must carry one; without a gate such a room cannot be served (503). */
  receipts?: ReceiptGate;
  /** Where a receipt that passed is sent on (the sponsor, which batches it). */
  forwarder?: ReceiptForwarder;
}

interface Proof {
  leaf: string;
  epoch?: number;
  docId?: string;
  linkId?: string;
}

const denied = (m: string) => new ApiError("FORBIDDEN", m);
const unavailable = () => new ApiError("UNAVAILABLE", "the chain cannot be read right now", 30);

function parseProof(p: unknown): Proof {
  if (typeof p !== "object" || p === null || Array.isArray(p))
    throw denied("a proof of access is required");
  const o = p as Record<string, unknown>;
  for (const k of Object.keys(o))
    if (k !== "leaf" && k !== "epoch" && k !== "docId" && k !== "linkId")
      throw new ApiError("BAD_REQUEST", `proof: unknown field "${k}"`);
  if (typeof o.leaf !== "string" || !HEX32.test(o.leaf))
    throw new ApiError("BAD_REQUEST", "proof.leaf must be 64 lowercase hex characters");
  const out: Proof = { leaf: o.leaf };
  if (o.epoch !== undefined) {
    if (typeof o.epoch !== "number" || !Number.isSafeInteger(o.epoch) || o.epoch < 0)
      throw new ApiError("BAD_REQUEST", "proof.epoch is invalid");
    out.epoch = o.epoch;
  }
  if (o.docId !== undefined) {
    if (typeof o.docId !== "string" || !HEX32.test(o.docId))
      throw new ApiError("BAD_REQUEST", "proof.docId is invalid");
    out.docId = o.docId;
  }
  if (o.linkId !== undefined) {
    if (typeof o.linkId !== "string" || !LINK_ID.test(o.linkId))
      throw new ApiError("BAD_REQUEST", "proof.linkId is invalid");
    out.linkId = o.linkId;
  }
  return out;
}

export class ChainGatedPolicy implements AccessPolicy {
  private readonly cache = new Map<
    string,
    { leaves: Set<string>; links: Map<string, bigint>; contentId: string; manifest: string | null }
  >();
  constructor(private readonly o: ChainGatedOptions) {}

  async check(ctx: {
    blob: { blobId: string };
    kind: "member" | "link" | "request";
    proof?: unknown;
    token?: Uint8Array;
    receiptBundle?: ReceiptBundle;
    sessionLive?: boolean;
  }): Promise<void | { afterMint?: () => void }> {
    // a file request is an upload slot for someone who is not a member: nothing on chain to ask
    if (ctx.kind === "request") return undefined;
    const proof = parseProof(ctx.proof);
    const rows = (await this.o.store.getAnchoredDocsForBlob(ctx.blob.blobId)).filter(
      (r) => proof.docId === undefined || r.docId === proof.docId,
    );
    if (rows.length === 0) throw denied("this file is not part of an anchored document");
    let refusal: ApiError | undefined;
    for (const docId of new Set(rows.map((r) => r.docId))) {
      try {
        return await this.checkDoc(
          docId,
          rows.filter((r) => r.docId === docId),
          proof,
          ctx.kind,
          ctx.token,
          ctx.receiptBundle,
          ctx.sessionLive === true,
        );
      } catch (e) {
        // a refusal for this document: another document that holds the same blob may still grant access; anything else
        // (the chain cannot be read) ends the request
        if (e instanceof ApiError && e.code !== "UNAVAILABLE") refusal ??= e;
        else throw e;
      }
    }
    throw refusal ?? denied("access is not granted");
  }

  private async checkDoc(
    docId: string,
    rows: DocRow[],
    proof: Proof,
    kind: "member" | "link",
    token: Uint8Array | undefined,
    bundle: ReceiptBundle | undefined,
    sessionLive: boolean,
  ): Promise<void | { afterMint?: () => void }> {
    const { chain } = this.o;
    const roomId = (rows[0] as DocRow).roomId;
    let rec: Awaited<ReturnType<ChainReader["getDocument"]>>;
    let flags: number;
    try {
      rec = await chain.getDocument(roomId, docId);
      flags = await chain.getRoomFlags(roomId);
    } catch {
      throw unavailable();
    }
    const state = docState(rec.status);
    if (state === "unknown") throw denied("the chain does not know this document");
    if (state === "retired") throw new ApiError("GONE", "this document was retired");
    if (state !== "active") throw denied("this document is not available");
    if (flags & ROOM_FLAG.PAUSED) throw denied("this room is paused");
    if (flags & ROOM_FLAG.MIGRATED) throw denied("this room has moved to a newer contract");
    // the current version only: a replaced one is out of reach even for someone who was a member of it
    if (proof.epoch !== undefined && BigInt(proof.epoch) !== rec.epoch)
      throw denied("that version of the document was replaced");
    const row = rows.find((r) => BigInt(r.epoch) === rec.epoch);
    if (!row) throw denied("that version of the document was replaced");
    if (row.manifestHash !== rec.manifestHash)
      throw denied("this is not the version the chain anchored");
    const version = await this.versionOf(row);
    // The leaf that is revocation-checked. For a member it is the one the requester names (every leaf is public: see the
    // note at the top, the real revocation of a member is the re-key). For a link it is NOT the requester's word: the link's
    // leaf is computed here from the link's id, the fetch token this request presented and the link's own expiry, so a link
    // holder cannot take another leaf of the manifest and slip past "stop sharing".
    let leaf = proof.leaf;
    if (kind === "link") {
      const exp = proof.linkId === undefined ? undefined : version.links.get(proof.linkId);
      if (exp === undefined || token === undefined) throw denied("a link proof must name the link");
      if (exp !== 0n && exp <= BigInt(this.o.clock.now()))
        throw new ApiError("GONE", "this link has expired");
      leaf = Buffer.from(
        leafHash(
          LEAF_KIND.link,
          linkCommit(Buffer.from(proof.linkId as string, "hex"), token),
          exp,
        ),
      ).toString("hex");
    }
    if (!version.leaves.has(leaf)) throw denied("this person is not a member of this version");
    let revoked: bigint[];
    try {
      revoked = await chain.isRevoked(roomId, docId, [leaf]);
    } catch {
      throw unavailable();
    }
    if ((revoked[0] ?? 0n) !== 0n) throw denied("access was revoked");
    // A room that requires receipts serves a member only against the reader's own signed receipt, checked here with the same
    // rules the sponsor applies, and passed on to the sponsor to be batched. Links have no device and no receipt.
    if (kind === "member" && (flags & ROOM_FLAG.RECEIPTS_REQUIRED) !== 0) {
      // a re-sign inside a live session opens no new download: no new receipt (the checks above still ran)
      if (sessionLive) return undefined;
      if (!this.o.receipts)
        throw new ApiError(
          "UNAVAILABLE",
          "this room needs receipts and this gateway cannot check them",
          60,
        );
      if (!bundle) throw denied("this room requires a signed receipt");
      const ok = await this.o.receipts.verify(bundle, {
        roomId,
        docId,
        contentId: version.contentId,
      });
      // passed on to the sponsor only once the download is really minted
      return { afterMint: () => this.o.forwarder?.add(ok, version.manifest) };
    }
    return undefined;
  }

  /** The member leaves and link expiries of an anchored version (decoded once; the manifest hash names them for ever). */
  private async versionOf(row: DocRow): Promise<{
    leaves: Set<string>;
    links: Map<string, bigint>;
    contentId: string;
    manifest: string | null;
  }> {
    const hit = this.cache.get(row.manifestHash);
    if (hit) return hit;
    const blob = await this.o.store.getBlob(row.envelopeBlob);
    if (!blob) throw denied("the document's envelope is gone");
    let bytes: Uint8Array;
    try {
      bytes = await readAll(await this.o.storage.read(blob.storageKey), MAX_ENVELOPE_READ);
    } catch {
      throw unavailable();
    }
    let env: ReturnType<typeof decodeEnvelopeV2>;
    let manifest: ReturnType<typeof decodeManifest>;
    try {
      env = decodeEnvelopeV2(bytes);
      manifest = decodeManifest(env.manifestBytes);
    } catch {
      throw denied("the document's envelope cannot be read");
    }
    // the envelope in the bucket must BE the anchored one: what it lists as members counts only if it hashes to the manifest the
    // chain anchored (an object swapped in storage changes nothing)
    if (Buffer.from(manifestHashOfBytes(env.manifestBytes)).toString("hex") !== row.manifestHash)
      throw denied("the stored envelope is not the anchored one");
    const v = {
      leaves: new Set(manifest.leaves.map((l) => Buffer.from(l).toString("hex"))),
      links: new Map(
        manifest.links.map((l) => [Buffer.from(l.linkId).toString("hex"), l.expiresAt]),
      ),
      contentId: Buffer.from(manifest.body.contentId).toString("hex"),
      // the manifest goes with a forwarded receipt so the sponsor can check the content (small ones only)
      manifest:
        env.manifestBytes.length <= 200 * 1024
          ? Buffer.from(env.manifestBytes).toString("base64url")
          : null,
    };
    this.cache.set(row.manifestHash, v);
    const max = this.o.cacheSize ?? 128;
    while (this.cache.size > max) this.cache.delete(this.cache.keys().next().value as string);
    return v;
  }
}

async function readAll(stream: ReadableStream<Uint8Array>, max: number): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > max) {
      await reader.cancel();
      throw new Error("too large");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}
