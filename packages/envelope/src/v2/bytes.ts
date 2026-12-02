// Byte helpers with no dependency on any cryptographic library (the pure subpath uses them).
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
