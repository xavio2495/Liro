// The primitives the v2 format is built from, each used exactly as SPEC-ENVELOPE-V2 §1.1 says:
//   H(domain, f1…fk)  SHAKE256-32 over str(domain) ‖ bytes(f1) ‖ …  (v1's framing, domain by registered name)
//   KMAC256(K, X, L, S)  NIST SP 800-185, fixed output length in bits, never the XOF mode
//   keccak256         the original Keccak-256 (EVM KECCAK256), for the member tree and the epoch-0 document id
import { keccak_256 } from "@noble/hashes/sha3.js";
import { kmac256 } from "@noble/hashes/sha3-addons.js";
import { type DomainName, domain } from "../domains.js";
import { hash as hashWithDomain } from "../encoding.js";

const te = new TextEncoder();

/** H(domain, fields…) with the domain taken from the registry by name. */
export function h(name: DomainName, ...fields: Uint8Array[]): Uint8Array {
  return hashWithDomain(domain(name), ...fields);
}

/** KMAC256 with output `bytes` long (L = 8·bytes bits) and the registered customisation string `name`. */
export function kmac(
  name: DomainName,
  key: Uint8Array,
  message: Uint8Array,
  bytes: number,
): Uint8Array {
  if (!Number.isInteger(bytes) || bytes < 1) {
    throw new RangeError("KMAC output length must be at least one byte (the XOF mode is not used)");
  }
  return kmac256(key, message, { dkLen: bytes, personalization: te.encode(domain(name)) });
}

export const keccak256 = (data: Uint8Array): Uint8Array => keccak_256(data);

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export const u8 = (n: number): Uint8Array => {
  if (!Number.isInteger(n) || n < 0 || n > 0xff) throw new RangeError("u8 out of range");
  return Uint8Array.of(n);
};
export const u32 = (n: number): Uint8Array => {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff_ffff) throw new RangeError("u32 out of range");
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
};
export const u64 = (n: bigint): Uint8Array => {
  if (n < 0n || n > 0xffff_ffff_ffff_ffffn) throw new RangeError("u64 out of range");
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n);
  return b;
};

export const toHex = (b: Uint8Array): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const fromHex = (s: string): Uint8Array => {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) throw new Error("not lower-case hex");
  return Uint8Array.from(s.match(/../g) ?? [], (x) => Number.parseInt(x, 16));
};

/** Constant-time equality for equal-length secrets (and false for different lengths). */
export function equalCt(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= (a[i] as number) ^ (b[i] as number);
  return d === 0;
}

/** Best-effort zeroisation of secret buffers (SEC-17): JavaScript gives no guarantee about copies, but live buffers are cleared. */
export function wipe(...buffers: Array<Uint8Array | undefined>): void {
  for (const b of buffers) b?.fill(0);
}
