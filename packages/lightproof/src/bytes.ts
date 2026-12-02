import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";

export { bytesToHex, concatBytes };

/** Hex with or without a 0x prefix to bytes. Throws on anything that is not hex. */
export function fromHex(hex: string): Uint8Array {
  return hexToBytes(hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex);
}

export function toHex0x(b: Uint8Array): string {
  return `0x${bytesToHex(b)}`;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; ++i) diff |= (a[i] as number) ^ (b[i] as number);
  return diff === 0;
}

/** Lexicographic comparison of two byte strings: negative, zero or positive. */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; ++i) {
    const d = (a[i] as number) - (b[i] as number);
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

export function startsWith(a: Uint8Array, prefix: Uint8Array): boolean {
  return a.length >= prefix.length && bytesEqual(a.subarray(0, prefix.length), prefix);
}

export function utf8(s: string): Uint8Array {
  return utf8ToBytes(s);
}

/** A big-endian 32-byte word from a non-negative bigint below 2^256. */
export function word(n: bigint): Uint8Array {
  if (n < 0n || n >= 1n << 256n) throw new RangeError("not a 256-bit word");
  return fromHex(n.toString(16).padStart(64, "0"));
}

export function wordToBigint(b: Uint8Array): bigint {
  if (b.length !== 32) throw new RangeError("a word is 32 bytes");
  return BigInt(toHex0x(b));
}
