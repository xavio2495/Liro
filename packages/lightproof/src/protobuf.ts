/** A minimal protobuf wire reader: just enough for the ICS23 proof messages. No dependency. */

export class ProtoError extends Error {
  constructor(message: string) {
    super(`protobuf: ${message}`);
    this.name = "ProtoError";
  }
}

export type Field =
  | { num: number; wire: 0; value: bigint }
  | { num: number; wire: 2; value: Uint8Array };

const MAX_VARINT_BYTES = 10;

export function readVarint(buf: Uint8Array, at: number): { value: bigint; next: number } {
  let result = 0n;
  let shift = 0n;
  for (let i = 0; i < MAX_VARINT_BYTES; ++i) {
    const b = buf[at + i];
    if (b === undefined) throw new ProtoError("truncated varint");
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value: result, next: at + i + 1 };
    shift += 7n;
  }
  throw new ProtoError("varint longer than 10 bytes");
}

/** The fields of a message, in order. Wire types other than varint and length-delimited are refused. */
export function* fields(buf: Uint8Array): Generator<Field> {
  let at = 0;
  while (at < buf.length) {
    const tag = readVarint(buf, at);
    at = tag.next;
    const num = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);
    if (num === 0) throw new ProtoError("field number 0");
    if (wire === 0) {
      const v = readVarint(buf, at);
      at = v.next;
      yield { num, wire: 0, value: v.value };
    } else if (wire === 2) {
      const len = readVarint(buf, at);
      at = len.next;
      const n = Number(len.value);
      if (len.value > BigInt(buf.length - at)) throw new ProtoError("length runs past the end");
      yield { num, wire: 2, value: buf.subarray(at, at + n) };
      at += n;
    } else {
      throw new ProtoError(`unsupported wire type ${wire}`);
    }
  }
}

/** The length prefix of a protobuf-style "VAR_PROTO" value. */
export function varintBytes(n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) throw new RangeError("bad length");
  const out: number[] = [];
  let v = n;
  while (v >= 0x80) {
    out.push((v % 0x80) | 0x80);
    v = Math.floor(v / 0x80);
  }
  out.push(v);
  return Uint8Array.from(out);
}
