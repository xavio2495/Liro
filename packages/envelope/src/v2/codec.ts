// A strict binary reader and writer for the v2 formats (SPEC-ENVELOPE-V2 §1.1): big-endian fixed integers,
// u32-length-framed bytes and strings, fixed-width fields with no prefix. The reader refuses truncated input, trailing
// bytes and out-of-range counts BEFORE it allocates anything for them.
import { concat, u8, u32, u64 } from "./bytes.js";
import { V2Error } from "./errors.js";

const te = new TextEncoder();
// A byte-order mark is kept, never silently dropped: otherwise two different byte strings would read as the same string, and
// a signature checked over the rebuilt fields would verify for a copy that no one signed.
const td = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export class W {
  private parts: Uint8Array[] = [];
  u8(n: number) {
    this.parts.push(u8(n));
    return this;
  }
  u16(n: number) {
    if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new RangeError("u16 out of range");
    this.parts.push(new Uint8Array([n >>> 8, n & 0xff]));
    return this;
  }
  u32(n: number) {
    this.parts.push(u32(n));
    return this;
  }
  u64(n: bigint) {
    this.parts.push(u64(n));
    return this;
  }
  fixed(b: Uint8Array, n: number, what: string) {
    if (b.length !== n) throw new RangeError(`${what} must be ${n} bytes`);
    this.parts.push(b);
    return this;
  }
  bytes(b: Uint8Array) {
    this.u32(b.length);
    this.parts.push(b);
    return this;
  }
  str(s: string) {
    return this.bytes(te.encode(s));
  }
  done(): Uint8Array {
    return concat(...this.parts);
  }
}

export class R {
  private off = 0;
  constructor(private readonly b: Uint8Array) {}
  private take(n: number): Uint8Array {
    if (!Number.isSafeInteger(n) || n < 0 || this.off + n > this.b.length)
      throw new V2Error("MALFORMED", "truncated input");
    const out = this.b.subarray(this.off, this.off + n);
    this.off += n;
    return out;
  }
  u8(): number {
    return this.take(1)[0] as number;
  }
  u16(): number {
    const t = this.take(2);
    return ((t[0] as number) << 8) | (t[1] as number);
  }
  u32(): number {
    const t = this.take(4);
    return new DataView(t.buffer, t.byteOffset, 4).getUint32(0);
  }
  u64(): bigint {
    const t = this.take(8);
    return new DataView(t.buffer, t.byteOffset, 8).getBigUint64(0);
  }
  fixed(n: number): Uint8Array {
    return this.take(n).slice();
  }
  /** Moves past `n` bytes without copying them. */
  skip(n: number): void {
    this.take(n);
  }
  bytes(max = 0xffff_ffff): Uint8Array {
    const n = this.u32();
    if (n > max) throw new V2Error("TOO_LARGE", "a field is longer than allowed");
    return this.take(n).slice();
  }
  str(max = 4096): string {
    const raw = this.bytes(max);
    try {
      return td.decode(raw);
    } catch {
      throw new V2Error("MALFORMED", "a string is not valid UTF-8");
    }
  }
  /** A count that is checked against its ceiling before the caller allocates for it. */
  count(max: number, what: string): number {
    const n = this.u32();
    if (n > max) throw new V2Error("TOO_LARGE", `too many ${what}`);
    return n;
  }
  get remaining(): number {
    return this.b.length - this.off;
  }
  end(): void {
    if (this.off !== this.b.length) throw new V2Error("MALFORMED", "trailing bytes");
  }
}
