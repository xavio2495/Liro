// Rotation certificates (SPEC-KEYS §5, ENV-H-5, K-3): an account's ML-DSA key can rotate, and what the old key signed must stay
// verifiable. The certificate carries BOTH public keys and is signed by BOTH keys, so it authenticates itself; a chain of them
// leads from any past key to the account's current on-chain key. A normal rotation does not invalidate what was signed before
// it; a compromised one rejects anchors at or after it.
import { mldsa87 } from "@qorechain/pqc";
import { domain } from "../../domains.js";
import { mldsaKeyFingerprint } from "../../encoding.js";
import { concat, equalCt, fromHex } from "../bytes.js";
import { R, W } from "../codec.js";
import { V2Error } from "../errors.js";
import { hashPure } from "../hash.js";
import { MLDSA87_PK, MLDSA87_SIG } from "./device.js";

export const REASON = { normal: 1, compromised: 2 } as const;

export interface RotationCert {
  account: string;
  oldKeyFp: Uint8Array;
  oldKey: Uint8Array;
  newKeyFp: Uint8Array;
  newKey: Uint8Array;
  /** Unix seconds: the owner's claim of when it happened. */
  effectiveTime: bigint;
  reason: 1 | 2;
  rotationSeq: bigint;
  /** The chain's own record of the rotation (K-3). */
  rotationTxHash: Uint8Array;
  rotationHeight: bigint;
  sigOld: Uint8Array;
  sigNew: Uint8Array;
}

const bad = (m: string) => new V2Error("CARD_INVALID", m);
const fp = (key: Uint8Array) => fromHex(mldsaKeyFingerprint(key).slice(2));

function body(c: Omit<RotationCert, "sigOld" | "sigNew">): Uint8Array {
  return new W()
    .str(domain("TAG_ROTATE"))
    .str(c.account)
    .fixed(c.oldKeyFp, 32, "oldKeyFp")
    .bytes(c.oldKey)
    .fixed(c.newKeyFp, 32, "newKeyFp")
    .bytes(c.newKey)
    .u64(c.effectiveTime)
    .u8(c.reason)
    .u64(c.rotationSeq)
    .fixed(c.rotationTxHash, 32, "rotationTxHash")
    .u64(c.rotationHeight)
    .done();
}
const signedBytes = (b: Uint8Array) => concat(new W().str(domain("KEY_ROTATION")).done(), b);

/** Both fingerprints must equal the fingerprint of the key beside them. */
export function validateRotationCert(c: Omit<RotationCert, "sigOld" | "sigNew">): void {
  if (c.oldKey.length !== MLDSA87_PK || c.newKey.length !== MLDSA87_PK)
    throw bad("a rotation certificate carries two ML-DSA-87 public keys");
  if (!equalCt(fp(c.oldKey), c.oldKeyFp) || !equalCt(fp(c.newKey), c.newKeyFp))
    throw bad("a key fingerprint does not match the key beside it");
  if (equalCt(c.oldKey, c.newKey)) throw bad("a rotation changes the key");
  if (c.reason !== 1 && c.reason !== 2) throw bad("unknown rotation reason");
}

export function signRotationCert(
  oldSecretKey: Uint8Array,
  newSecretKey: Uint8Array,
  c: Omit<RotationCert, "sigOld" | "sigNew">,
): RotationCert {
  validateRotationCert(c);
  const m = signedBytes(body(c));
  return {
    ...c,
    sigOld: mldsa87.sign(oldSecretKey, m, { hedged: true }),
    sigNew: mldsa87.sign(newSecretKey, m, { hedged: true }),
  };
}

export function encodeRotationCert(c: RotationCert): Uint8Array {
  validateRotationCert(c);
  return new W().bytes(body(c)).bytes(c.sigOld).bytes(c.sigNew).done();
}

export function decodeRotationCert(bytes: Uint8Array): RotationCert {
  const r = new R(bytes);
  const bb = r.bytes(32 * 1024);
  const sigOld = r.bytes(MLDSA87_SIG);
  const sigNew = r.bytes(MLDSA87_SIG);
  r.end();
  const b = new R(bb);
  if (b.str(64) !== domain("TAG_ROTATE")) throw bad("not a rotation certificate");
  const c: RotationCert = {
    account: b.str(64),
    oldKeyFp: b.fixed(32),
    oldKey: b.bytes(MLDSA87_PK),
    newKeyFp: b.fixed(32),
    newKey: b.bytes(MLDSA87_PK),
    effectiveTime: b.u64(),
    reason: b.u8() as 1 | 2,
    rotationSeq: b.u64(),
    rotationTxHash: b.fixed(32),
    rotationHeight: b.u64(),
    sigOld,
    sigNew,
  };
  b.end();
  validateRotationCert(c);
  if (!equalCt(encodeRotationCert(c), bytes))
    throw new V2Error("NON_CANONICAL", "the certificate is not in its canonical form");
  return c;
}

export const rotationCertHash = (certBytes: Uint8Array): Uint8Array =>
  hashPure("ROTATION_CERT", certBytes);

/** Both signatures must verify, each under the key it names. */
export function verifyRotationCert(c: RotationCert): boolean {
  try {
    const m = signedBytes(body(c));
    return mldsa87.verify(c.oldKey, m, c.sigOld) && mldsa87.verify(c.newKey, m, c.sigNew);
  } catch {
    return false;
  }
}

export interface KeyPeriod {
  key: Uint8Array;
  /** The certificate that retired this key, or null for the account's current key. */
  retiredBy: RotationCert | null;
}

/**
 * Orders the certificates into a chain ending at the account's current on-chain key and returns every key the account has
 * had, with the certificate that retired it. Fails if any certificate is for another account, does not verify under both
 * keys, breaks the chain, repeats or reorders `rotationSeq`, or does not end at `currentKey`.
 */
export function keyPeriods(
  account: string,
  currentKey: Uint8Array,
  certs: readonly RotationCert[],
): { ok: true; periods: KeyPeriod[] } | { ok: false; reason: string } {
  if (certs.length === 0) return { ok: true, periods: [{ key: currentKey, retiredBy: null }] };
  const sorted = [...certs].sort((a, b) =>
    a.rotationSeq < b.rotationSeq ? -1 : a.rotationSeq > b.rotationSeq ? 1 : 0,
  );
  for (let i = 0; i < sorted.length; i++) {
    const c = sorted[i] as RotationCert;
    if (c.account !== account) return { ok: false, reason: "a certificate is for another account" };
    if (!verifyRotationCert(c))
      return { ok: false, reason: "a rotation certificate does not verify under both its keys" };
    if (i > 0) {
      const p = sorted[i - 1] as RotationCert;
      if (c.rotationSeq <= p.rotationSeq)
        return { ok: false, reason: "rotation sequence numbers must strictly increase" };
      if (!equalCt(c.oldKey, p.newKey))
        return { ok: false, reason: "the certificates do not form a chain" };
    }
  }
  const last = sorted[sorted.length - 1] as RotationCert;
  if (!equalCt(last.newKey, currentKey))
    return { ok: false, reason: "the chain does not end at the account's current key" };
  const periods: KeyPeriod[] = sorted.map((c) => ({ key: c.oldKey, retiredBy: c }));
  periods.push({ key: currentKey, retiredBy: null });
  return { ok: true, periods };
}

export type KeyJudgement = { status: "pass" | "fail"; detail: string; warning?: string };

/**
 * Whether a manifest signed under `period` was anchored in time. A normal rotation does not invalidate what came before it;
 * a compromised rotation rejects anchors at or after it and warns about earlier ones. The chain's own block height is used when
 * the caller could confirm the rotation transaction; otherwise the owner's claimed time, with a warning that it is a claim.
 */
export function judgeKeyPeriod(
  period: KeyPeriod,
  anchor: { anchoredAt: bigint; anchoredBlock: bigint },
  confirmedRotationHeight: boolean,
): KeyJudgement {
  const c = period.retiredBy;
  if (!c) return { status: "pass", detail: "the account's current key" };
  const before = confirmedRotationHeight
    ? anchor.anchoredBlock < c.rotationHeight
    : anchor.anchoredAt < c.effectiveTime;
  const claim = confirmedRotationHeight ? undefined : "the rotation time is the owner's claim";
  if (!before) {
    return {
      status: "fail",
      detail:
        c.reason === REASON.compromised
          ? "signed with a key that was reported compromised before this version was recorded"
          : "signed with a key that had already been replaced when this version was recorded",
      ...(claim ? { warning: claim } : {}),
    };
  }
  if (c.reason === REASON.compromised)
    return {
      status: "pass",
      detail: "signed before the key was reported compromised",
      warning: "signed with a key later reported compromised",
    };
  return {
    status: "pass",
    detail: "signed before the key was replaced",
    ...(claim ? { warning: claim } : {}),
  };
}
