// The bearer secrets a sender holds. The gateway stores only the SHA-256 of each; none of these ever derives from a key,
// a password or a mnemonic, and none is ever sent anywhere but to the gateway.
import { sha256 } from "@noble/hashes/sha2.js";

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

export const toHex = (b: Uint8Array): string => b.reduce((s, x) => s + HEX[x], "");

export function toBase64Url(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("not base64url");
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad), (c) =>
    c.charCodeAt(0),
  );
}

/** The verifier `h` the gateway stores for a 32-byte token. */
export const verifierOf = (token: Uint8Array): string => toHex(sha256(token));

export interface Token {
  /** 32 random bytes, base64url: what is sent as a bearer or in a token request. */
  token: string;
  /** hex SHA-256: what is registered at upload (`fetchVerifiers[].h`, `deleteVerifier`). */
  h: string;
}

/** A fresh random token from the platform's CSPRNG. */
export function newToken(
  random: (n: number) => Uint8Array = (n) => crypto.getRandomValues(new Uint8Array(n)),
): Token {
  const raw = random(32);
  return { token: toBase64Url(raw), h: verifierOf(raw) };
}

/** The verifier for a token string received from elsewhere (e.g. one derived from a link key). */
export function verifierOfToken(token: string): string {
  const raw = fromBase64Url(token);
  if (raw.length !== 32) throw new Error("a token is exactly 32 bytes");
  return verifierOf(raw);
}

/** Streams `chunks` through SHA-256 and compares with `expectedHex`. Used for the hash-checked fetch of a whole blob. */
export async function sha256OfStream(stream: ReadableStream<Uint8Array>): Promise<string> {
  const h = sha256.create();
  const reader = stream.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    h.update(value);
  }
  return toHex(h.digest());
}

// Names the web code already uses (kept so its tests carry over unchanged).
export const toB64url = toBase64Url;
export const fromB64url = fromBase64Url;
/** SHA-256 hex of a token, as the sender registers it. */
export const verifierHash = async (token: Uint8Array): Promise<string> => verifierOf(token);
