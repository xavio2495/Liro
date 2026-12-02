// Hand-over statements and ownership (SPEC-ENVELOPE-V2 §12, check 6c). The owner at epoch N is the target of the last
// hand-over with effectiveEpoch <= N (the epoch-0 signer if there is none), and only that owner may sign epoch N.
// A hand-over is signed by the owner it hands over FROM, is bound to one room and one document, and the effective epochs
// along the chain strictly increase.
import { mldsa87 } from "@qorechain/pqc";
import { domain } from "../domains.js";
import { R, W } from "./codec.js";
import { equalCt } from "./crypto.js";
import { V2Error } from "./errors.js";
import { decodeSignerRef, encodeSignerRef, type SignerRef, signerHash } from "./manifest.js";

export interface Handover {
  roomId: Uint8Array;
  docId: Uint8Array;
  fromSignerHash: Uint8Array;
  toSignerHash: Uint8Array;
  effectiveEpoch: bigint;
  signature: Uint8Array;
  /** Who signed it (so a verifier can find the key): `signerHash(fromRef)` must equal `fromSignerHash`. Not signed itself; bound by the hash. */
  fromRef: SignerRef;
}

/** The statement body: Writer{ str("liro/v2/handover"), roomId, docId, fromSignerHash, toSignerHash, u64(effectiveEpoch) }. */
export function encodeHandoverStatement(h: Omit<Handover, "signature" | "fromRef">): Uint8Array {
  return new W()
    .str(domain("HANDOVER"))
    .fixed(h.roomId, 32, "roomId")
    .fixed(h.docId, 32, "docId")
    .fixed(h.fromSignerHash, 32, "fromSignerHash")
    .fixed(h.toSignerHash, 32, "toSignerHash")
    .u64(h.effectiveEpoch)
    .done();
}

const signedBytes = (statement: Uint8Array): Uint8Array => {
  const prefix = new W().str(domain("HANDOVER_SIG")).done();
  const out = new Uint8Array(prefix.length + statement.length);
  out.set(prefix);
  out.set(statement, prefix.length);
  return out;
};

export const signHandover = (
  secretKey: Uint8Array,
  h: Omit<Handover, "signature" | "fromRef">,
): Uint8Array => mldsa87.sign(secretKey, signedBytes(encodeHandoverStatement(h)), { hedged: true });

export function verifyHandoverSignature(publicKey: Uint8Array, h: Handover): boolean {
  try {
    return mldsa87.verify(publicKey, signedBytes(encodeHandoverStatement(h)), h.signature);
  } catch {
    return false;
  }
}

/** Wire form in the trailer: statement ‖ bytes(signature). */
export function encodeHandover(h: Handover): Uint8Array {
  const st = encodeHandoverStatement(h);
  return new W().bytes(st).bytes(h.signature).bytes(encodeSignerRef(h.fromRef)).done();
}

export function decodeHandover(bytes: Uint8Array): Handover {
  const r = new R(bytes);
  const st = new R(r.bytes(512));
  const signature = r.bytes(4627);
  const fromRef = decodeSignerRef(r.bytes(4096));
  r.end();
  if (st.str(64) !== domain("HANDOVER"))
    throw new V2Error("MALFORMED", "not a hand-over statement");
  const h: Handover = {
    roomId: st.fixed(32),
    docId: st.fixed(32),
    fromSignerHash: st.fixed(32),
    toSignerHash: st.fixed(32),
    effectiveEpoch: st.u64(),
    signature,
    fromRef,
  };
  st.end();
  if (!equalCt(signerHash(h.fromRef), h.fromSignerHash))
    throw new V2Error("MALFORMED", "a hand-over's signer reference does not match its signer hash");
  return h;
}

export interface OwnerInput {
  roomId: Uint8Array;
  docId: Uint8Array;
  /** signerHash of whoever signed epoch 0. */
  epoch0Signer: Uint8Array;
  handovers: readonly Handover[];
  /**
   * Checks the signature of one hand-over under the key of its `fromSignerHash` (the verifier resolves that key like any
   * signer, through the account, a device card or a rotation chain). Returns false when it does not verify.
   */
  verifySignature: (h: Handover) => boolean;
}

export type OwnerResult =
  | { ok: true; owners: Array<{ fromEpoch: bigint; signerHash: Uint8Array }> }
  | { ok: false; reason: string };

/** Validates the chain of hand-overs and returns the owner timeline (who owns from which epoch). */
export function ownershipTimeline(i: OwnerInput): OwnerResult {
  const owners = [{ fromEpoch: 0n, signerHash: i.epoch0Signer }];
  let last = 0n;
  for (const h of i.handovers) {
    if (!equalCt(h.roomId, i.roomId) || !equalCt(h.docId, i.docId))
      return { ok: false, reason: "a hand-over is bound to another room or document" };
    if (h.effectiveEpoch <= last)
      return { ok: false, reason: "effective epochs must strictly increase" };
    const current = owners[owners.length - 1]?.signerHash as Uint8Array;
    if (!equalCt(signerHash(h.fromRef), h.fromSignerHash))
      return { ok: false, reason: "a hand-over's signer reference does not match its signer hash" };
    if (!equalCt(h.fromSignerHash, current))
      return { ok: false, reason: "a hand-over was not signed by the owner it hands over from" };
    if (!i.verifySignature(h))
      return { ok: false, reason: "a hand-over signature does not verify" };
    owners.push({ fromEpoch: h.effectiveEpoch, signerHash: h.toSignerHash });
    last = h.effectiveEpoch;
  }
  return { ok: true, owners };
}

/** The owner at `epoch`: the last timeline entry that started at or before it. */
export function ownerAt(
  owners: ReadonlyArray<{ fromEpoch: bigint; signerHash: Uint8Array }>,
  epoch: bigint,
): Uint8Array {
  let cur = owners[0]?.signerHash as Uint8Array;
  for (const o of owners) if (o.fromEpoch <= epoch) cur = o.signerHash;
  return cur;
}

/** Check 6c for one version: is `signer` the owner at `epoch`? (Rotation chains of the same account are resolved by the caller.) */
export const isOwnerAt = (
  owners: ReadonlyArray<{ fromEpoch: bigint; signerHash: Uint8Array }>,
  signer: Uint8Array,
  epoch: bigint,
): boolean => equalCt(ownerAt(owners, epoch), signer);
