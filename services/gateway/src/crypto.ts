// Thin wrappers over node:crypto. Nothing here is a primitive: SHA-256, HMAC-SHA-256 and the OS RNG only.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const B32 = "abcdefghijklmnopqrstuvwxyz234567";

export const sha256Hex = (data: Uint8Array | string): string =>
  createHash("sha256").update(data).digest("hex");

export const hmacHex = (key: Uint8Array | string, data: string): string =>
  createHmac("sha256", key).update(data).digest("hex");

/** RFC 4648 base32, lowercase, no padding. */
export function base32(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let acc = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(acc >>> (bits - 5)) & 31];
      bits -= 5;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out;
}

/** 128-bit random id, 26 base32 characters. */
export const randomId = (): string => base32(randomBytes(16));

export const randomBytesB64u = (n: number): string => randomBytes(n).toString("base64url");

export const BLOB_ID_RE = /^[a-z2-7]{26}$/;

/** Constant-time string equality (length differences are not secret here: all compared values are fixed-width hex). */
export function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** A bearer token is exactly 32 bytes in base64url. Returns the bytes' SHA-256 (the verifier `h`), or null if malformed. */
export function hashToken(token: string): string | null {
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const bytes = Buffer.from(token, "base64url");
  if (bytes.length !== 32) return null;
  return sha256Hex(bytes);
}
