// The consent an account gives to be found by an email address in the relay's opt-in directory (SPEC-ENVELOPE-V2 §7.7,
// SPEC-SERVICES §3.2): "this email hash belongs to this account", signed by the account's registered ML-DSA key, so nobody can
// bind a stranger's account to an address they own, and the account decides how long the binding may stand (at most 30 days).
// The format only carries the 32-byte hash of the email as the relay computes it; the relay proves control of the mailbox.
import { mldsa87 } from "@qorechain/pqc";
import { domain } from "../../domains.js";
import { isCanonicalQorAddress } from "../../encoding.js";
import { concat, equalCt } from "../bytes.js";
import { R, W } from "../codec.js";
import { V2Error } from "../errors.js";
import { MLDSA87_PK, MLDSA87_SIG } from "./device.js";

export const MAX_EMAIL_CONSENT_LIFETIME_SECONDS = 30n * 86_400n;
export const MAX_EMAIL_CONSENT_SKEW_SECONDS = 300n;

export interface DirectoryEmailBody {
  /** 32 bytes: the relay's hash of the normalised email. */
  emailHash: Uint8Array;
  /** The `qor1…` account that consents. */
  account: string;
  /** The chain the binding is for, e.g. `qorechain-diana`. */
  chainId: string;
  issuedAt: bigint;
  expiresAt: bigint;
}
export interface DirectoryEmailConsent extends DirectoryEmailBody {
  signature: Uint8Array;
}

const bad = (m: string) => new V2Error("MALFORMED", m);
const prefix = () => new W().str(domain("DIR_EMAIL")).done();
const U64 = 0xffff_ffff_ffff_ffffn;

export function validateDirectoryEmailBody(b: DirectoryEmailBody): void {
  if (b.emailHash.length !== 32) throw bad("an email hash is 32 bytes");
  if (!isCanonicalQorAddress(b.account)) throw bad("the account is not a canonical qor1 address");
  if (b.chainId.length < 1 || b.chainId.length > 64)
    throw bad("the chain id is 1 to 64 characters");
  if (b.issuedAt < 0n || b.expiresAt > U64) throw bad("a time is out of range");
  if (b.expiresAt <= b.issuedAt) throw bad("a consent expires after it is issued");
  if (b.expiresAt - b.issuedAt > MAX_EMAIL_CONSENT_LIFETIME_SECONDS)
    throw bad("a consent lasts at most 30 days");
}

export function encodeDirectoryEmailBody(b: DirectoryEmailBody): Uint8Array {
  validateDirectoryEmailBody(b);
  return new W()
    .str(domain("TAG_DIR_EMAIL"))
    .fixed(b.emailHash, 32, "emailHash")
    .str(b.account)
    .str(b.chainId)
    .u64(b.issuedAt)
    .u64(b.expiresAt)
    .done();
}

/** Signs with the account's ML-DSA-87 key, domain `liro/v2/directory-email`. */
export function signDirectoryEmailConsent(
  accountSecretKey: Uint8Array,
  b: DirectoryEmailBody,
): DirectoryEmailConsent {
  const bytes = encodeDirectoryEmailBody(b);
  return {
    ...b,
    signature: mldsa87.sign(accountSecretKey, concat(prefix(), bytes), { hedged: true }),
  };
}

/** `Writer{ bytes(body), bytes(signature, 4627) }`. */
export function encodeDirectoryEmailConsent(c: DirectoryEmailConsent): Uint8Array {
  if (c.signature.length !== MLDSA87_SIG) throw bad("a consent signature is 4627 bytes");
  return new W().bytes(encodeDirectoryEmailBody(c)).bytes(c.signature).done();
}

export function decodeDirectoryEmailConsent(bytes: Uint8Array): DirectoryEmailConsent {
  const r = new R(bytes);
  const bodyBytes = r.bytes(1024);
  const signature = r.bytes(MLDSA87_SIG);
  r.end();
  const b = new R(bodyBytes);
  if (b.str(64) !== domain("TAG_DIR_EMAIL")) throw bad("not a directory email consent");
  const c: DirectoryEmailConsent = {
    emailHash: b.fixed(32),
    account: b.str(128),
    chainId: b.str(64),
    issuedAt: b.u64(),
    expiresAt: b.u64(),
    signature,
  };
  b.end();
  validateDirectoryEmailBody(c);
  if (!equalCt(encodeDirectoryEmailConsent(c), bytes))
    throw new V2Error("NON_CANONICAL", "the consent is not in its canonical form");
  return c;
}

export function verifyDirectoryEmailConsentSignature(
  accountPublicKey: Uint8Array,
  c: DirectoryEmailConsent,
): boolean {
  try {
    if (accountPublicKey.length !== MLDSA87_PK) return false;
    return mldsa87.verify(
      accountPublicKey,
      concat(prefix(), encodeDirectoryEmailBody(c)),
      c.signature,
    );
  } catch {
    return false;
  }
}

export type DirectoryEmailRefusal =
  | "malformed"
  | "wrong_email"
  | "wrong_account"
  | "wrong_chain"
  | "not_yet_valid"
  | "expired"
  | "signature_invalid";
export type DirectoryEmailVerdict =
  | { ok: true; consent: DirectoryEmailConsent }
  | { ok: false; reason: DirectoryEmailRefusal };

/**
 * Checks, in this order: canonical, for this email hash, this account, this chain, not issued ahead of the checker's clock
 * (5 minutes of skew), not expired, signed by `accountPublicKey` (the key the chain registers for the account: the caller
 * reads it). Proving control of the mailbox is the relay's own step; this is the account's side of the binding.
 */
export function verifyDirectoryEmailConsent(i: {
  consent: Uint8Array;
  accountPublicKey: Uint8Array;
  emailHash: Uint8Array;
  account: string;
  chainId: string;
  now: bigint;
}): DirectoryEmailVerdict {
  let c: DirectoryEmailConsent;
  try {
    c = decodeDirectoryEmailConsent(i.consent);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (!equalCt(c.emailHash, i.emailHash)) return { ok: false, reason: "wrong_email" };
  if (c.account !== i.account) return { ok: false, reason: "wrong_account" };
  if (c.chainId !== i.chainId) return { ok: false, reason: "wrong_chain" };
  if (c.issuedAt > i.now + MAX_EMAIL_CONSENT_SKEW_SECONDS)
    return { ok: false, reason: "not_yet_valid" };
  if (i.now > c.expiresAt) return { ok: false, reason: "expired" };
  if (!verifyDirectoryEmailConsentSignature(i.accountPublicKey, c))
    return { ok: false, reason: "signature_invalid" };
  return { ok: true, consent: c };
}
