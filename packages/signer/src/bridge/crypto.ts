import { createCipheriv, createDecipheriv, randomBytes, timingSafeEqual } from "node:crypto";
import { v2 } from "@liro/envelope";
import { kmac256 } from "@noble/hashes/sha3-addons.js";
import { SignerError } from "../config.js";
import { H } from "../keystore/crypto.js";

/**
 * The bridge's cryptography (SPEC-BRIDGE §4). Every field of every transcript is length-framed with the envelope's own
 * writer, so adding a field or an endpoint can never create an ambiguity between fields. All customisation strings are
 * `liro/bridge/2/<name>`. This module has no state; the page's mirror of it (web/) must produce the same bytes, which the
 * known-answer vectors in test/bridge-vectors.test.ts pin.
 */
const te = new TextEncoder();
export const label = (name: string): string => `liro/bridge/2/${name}`;
export const writer = (): v2.W => new v2.W();

/** KMAC256 (SP 800-185) with `L` = `bits` and the customisation string `liro/bridge/2/<name>`. */
export function kmac(key: Uint8Array, message: Uint8Array, name: string, bits = 256): Uint8Array {
  return kmac256(key, message, { dkLen: bits / 8, personalization: te.encode(label(name)) });
}

/** `H(x)`: the envelope's SHAKE256 framing under the domain `liro/bridge/2/hash`, 32 bytes. */
export const hash = (x: Uint8Array): Uint8Array => H(label("hash"), x);

/** Constant-time equality; different lengths are simply unequal. */
export function equalCt(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

export const b64u = (b: Uint8Array): string => Buffer.from(b).toString("base64url");
export function unb64u(s: unknown, len?: number): Uint8Array {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) {
    throw new SignerError("BAD_REQUEST", "a byte field is not base64url");
  }
  const out = new Uint8Array(Buffer.from(s, "base64url"));
  if (len !== undefined && out.length !== len) {
    throw new SignerError("BAD_REQUEST", "a byte field has the wrong length");
  }
  return out;
}

// ---- per-message authentication (§4.2)

export interface RequestFacts {
  method: string;
  path: string;
  seq: bigint;
  body: Uint8Array;
  origin: string;
}

/** `X-Liro-Mac`: KMAC256(sessionKey, Writer{ str(method), str(path), u64(seq), fixed(32)(H(body)), str(origin) }). */
export function requestMac(sessionKey: Uint8Array, r: RequestFacts): Uint8Array {
  const msg = writer()
    .str(r.method)
    .str(r.path)
    .u64(r.seq)
    .fixed(hash(r.body), 32, "H(body)")
    .str(r.origin)
    .done();
  return kmac(sessionKey, msg, "req");
}

/** `X-Liro-Rmac`: KMAC256(sessionKey, Writer{ fixed(32)(reqMac), u16(status), fixed(32)(H(body)) }). */
export function responseMac(
  sessionKey: Uint8Array,
  reqMac: Uint8Array,
  status: number,
  body: Uint8Array,
): Uint8Array {
  const msg = writer()
    .fixed(reqMac, 32, "reqMac")
    .u16(status)
    .fixed(hash(body), 32, "H(body)")
    .done();
  return kmac(sessionKey, msg, "resp");
}

// ---- sealed secret fields (§4.2)

export type Direction = "c2s" | "s2c";

/** The key of one message in one direction: KMAC256(sessionKey, Writer{ str(dir), u64(seq) }, "enc"). */
const messageKey = (sessionKey: Uint8Array, dir: Direction, seq: bigint): Uint8Array =>
  kmac(sessionKey, writer().str(dir).u64(seq).done(), "enc");

/** AAD of a REQUEST field: Writer{ str(path), u64(seq), str(sessionId) } (it cannot hold the request MAC: circular). */
export const aadRequest = (path: string, seq: bigint, sessionId: string): Uint8Array =>
  writer().str(path).u64(seq).str(sessionId).done();

/** AAD of a RESPONSE field: Writer{ str(path), u64(seq), fixed(32)(reqMac) }. */
export const aadResponse = (path: string, seq: bigint, reqMac: Uint8Array): Uint8Array =>
  writer().str(path).u64(seq).fixed(reqMac, 32, "reqMac").done();

/**
 * AES-256-GCM under a key of its own for this direction and sequence number, with a RANDOM 96-bit nonce sent in front:
 * the result is nonce ‖ ciphertext ‖ 16-byte tag, base64url. A message may carry any number of sealed fields and they
 * never share a (key, nonce) pair, so no structure of an endpoint can ever make GCM leak plaintext XORs.
 */
export function sealField(
  sessionKey: Uint8Array,
  dir: Direction,
  seq: bigint,
  aad: Uint8Array,
  plaintext: Uint8Array,
): string {
  const key = messageKey(sessionKey, dir, seq);
  const nonce = randomBytes(12);
  try {
    const c = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
    c.setAAD(aad);
    return b64u(Buffer.concat([nonce, c.update(plaintext), c.final(), c.getAuthTag()]));
  } finally {
    key.fill(0);
  }
}

export function openField(
  sessionKey: Uint8Array,
  dir: Direction,
  seq: bigint,
  aad: Uint8Array,
  sealed: unknown,
): Uint8Array {
  const raw = unb64u(sealed);
  if (raw.length < 12 + 16) throw new SignerError("BAD_REQUEST", "a sealed field is too short");
  const key = messageKey(sessionKey, dir, seq);
  try {
    const d = createDecipheriv("aes-256-gcm", key, raw.subarray(0, 12), { authTagLength: 16 });
    d.setAAD(aad);
    d.setAuthTag(raw.subarray(raw.length - 16));
    return new Uint8Array(Buffer.concat([d.update(raw.subarray(12, raw.length - 16)), d.final()]));
  } catch {
    throw new SignerError("BAD_REQUEST", "a sealed field does not open");
  } finally {
    key.fill(0);
  }
}
