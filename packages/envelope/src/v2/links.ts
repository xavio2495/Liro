// Link entries (SPEC-ENVELOPE-V2 §8): a link secret s (the link key, an Argon2id output of a password, or both), a KEK, a
// derived wrap nonce, the wrapped DEK, a fetch token and a commitment that becomes a leaf of the member tree. Argon2id
// parameters are signed in the manifest and bounded here before any hash is computed.
import { argon2id } from "@noble/hashes/argon2.js";
import { gcmDecrypt, gcmEncrypt } from "../native.js";
import { concat, h, kmac, wipe } from "./crypto.js";
import { V2Error } from "./errors.js";
import { linkCommit } from "./members.js";

export const LINK_MODE = { key: 1, password: 2, keyPassword: 3 } as const;
export type LinkMode = (typeof LINK_MODE)[keyof typeof LINK_MODE];

export interface Argon2Params {
  /** Memory in KiB. */
  mKiB: number;
  t: number;
  p: number;
  salt: Uint8Array;
}

/** Bounds a decoder enforces BEFORE computing anything: a hostile manifest must not make a browser allocate gigabytes. */
export const ARGON2_BOUNDS = {
  mKiB: { min: 19 * 1024, max: 256 * 1024 },
  t: { min: 2, max: 10 },
  p: 1,
} as const;
/** Largest memory a phone-class device is asked to spend (refused with a plain message above it). */
export const PHONE_MAX_KIB = 128 * 1024;

export function validateArgon2Params(
  p: Argon2Params,
  o: { testing?: boolean; deviceMaxKiB?: number } = {},
): void {
  if (p.salt.length !== 16)
    throw new V2Error("LINK_PARAMS_REJECTED", "the Argon2 salt is 16 bytes");
  if (!Number.isInteger(p.mKiB) || !Number.isInteger(p.t) || !Number.isInteger(p.p)) {
    throw new V2Error("LINK_PARAMS_REJECTED", "Argon2 parameters must be integers");
  }
  if (p.p !== ARGON2_BOUNDS.p)
    throw new V2Error("LINK_PARAMS_REJECTED", "Argon2 parallelism must be 1");
  if (!o.testing) {
    if (p.mKiB < ARGON2_BOUNDS.mKiB.min || p.mKiB > ARGON2_BOUNDS.mKiB.max) {
      throw new V2Error("LINK_PARAMS_REJECTED", "Argon2 memory is outside 19 to 256 MiB");
    }
    if (p.t < ARGON2_BOUNDS.t.min || p.t > ARGON2_BOUNDS.t.max)
      throw new V2Error("LINK_PARAMS_REJECTED", "Argon2 passes are outside 2 to 10");
  }
  if (o.deviceMaxKiB !== undefined && p.mKiB > o.deviceMaxKiB) {
    throw new V2Error("LINK_PARAMS_REJECTED", "this link needs more memory than this device has");
  }
}

export interface LinkSecretInput {
  mode: LinkMode;
  linkKey?: Uint8Array;
  password?: Uint8Array;
  params?: Argon2Params;
  /**
   * The most memory this device will spend on a link, in KiB. Defaults to the phone-class limit (128 MiB), so a hostile
   * link cannot ask a phone for 256 MiB unless the caller raises it deliberately (a desktop may).
   */
  deviceMaxKiB?: number;
}

/** @internal Shared by the public function and the test-profile function in `@liro/envelope/testing`. */
export function deriveLinkSecretWith(i: LinkSecretInput, testing: boolean): Uint8Array {
  if (i.mode === LINK_MODE.key) {
    if (!i.linkKey || i.linkKey.length !== 32)
      throw new RangeError("a key link needs a 32-byte link key");
    return i.linkKey.slice(); // a copy: wiping the secret must never wipe the caller's link key
  }
  if (!i.password || !i.params)
    throw new RangeError("a password link needs a password and Argon2 parameters");
  validateArgon2Params(i.params, { testing, deviceMaxKiB: i.deviceMaxKiB ?? PHONE_MAX_KIB });
  const out = argon2id(i.password, i.params.salt, {
    t: i.params.t,
    m: i.params.mKiB,
    p: i.params.p,
    dkLen: 32,
  });
  if (i.mode === LINK_MODE.password) return out;
  if (!i.linkKey || i.linkKey.length !== 32)
    throw new RangeError("a key+password link needs a 32-byte link key");
  const s = kmac("LINK_2F", i.linkKey, out, 32);
  wipe(out);
  return s;
}

/** s = linkKey | Argon2id(password) | KMAC256(linkKey, Argon2id(password), 256, "liro/v2/link-2f"). Production bounds only. */
export const deriveLinkSecret = (i: LinkSecretInput): Uint8Array => deriveLinkSecretWith(i, false);

/**
 * The bytes of a link password. Passwords are GENERATED words from the fixed list, so there is one canonical form:
 * Unicode NFKD, lower case, words separated by a single "-". The page and the CLI must produce the same bytes from what
 * a person types (capitals, spaces, commas or dashes between words).
 */
export function passwordBytes(text: string): Uint8Array {
  const canonical = text
    .normalize("NFKD")
    .toLowerCase()
    .trim()
    .split(/[\s,._-]+/)
    .filter(Boolean)
    .join("-");
  return new TextEncoder().encode(canonical);
}

const material = (docCtx: Uint8Array, linkId: Uint8Array) => {
  if (linkId.length !== 16) throw new RangeError("linkId is 16 bytes");
  return concat(docCtx, linkId);
};

export interface LinkWrap {
  wrap: Uint8Array;
  fetchToken: Uint8Array;
  /** The commitment that goes into the member tree as a kind-2 leaf. */
  commit: Uint8Array;
}

export async function wrapLink(
  s: Uint8Array,
  docCtx: Uint8Array,
  linkId: Uint8Array,
  dek: Uint8Array,
): Promise<LinkWrap> {
  if (dek.length !== 32) throw new RangeError("the DEK is 32 bytes");
  const m = material(docCtx, linkId);
  const kek = kmac("LINK_KEK", s, m, 32);
  const nonce = kmac("LINK_NONCE", s, m, 12);
  const wrap = await gcmEncrypt(kek, nonce, h("LINK", docCtx, linkId), dek);
  const fetchToken = kmac("LINK_FETCH", s, linkId, 32);
  return { wrap, fetchToken, commit: linkCommit(linkId, fetchToken) };
}

/** Recovers the DEK. A wrong key and a wrong password are the same error: BAD_PASSWORD (no oracle). */
export async function unwrapLink(
  s: Uint8Array,
  docCtx: Uint8Array,
  linkId: Uint8Array,
  wrap: Uint8Array,
): Promise<Uint8Array> {
  const m = material(docCtx, linkId);
  try {
    return await gcmDecrypt(
      kmac("LINK_KEK", s, m, 32),
      kmac("LINK_NONCE", s, m, 12),
      h("LINK", docCtx, linkId),
      wrap,
    );
  } catch {
    throw new V2Error("BAD_PASSWORD", "the link secret or password did not work");
  }
}

/** The fetch token a holder of the link secret presents to the gateway. */
export const linkFetchToken = (s: Uint8Array, linkId: Uint8Array): Uint8Array =>
  kmac("LINK_FETCH", s, linkId, 32);
