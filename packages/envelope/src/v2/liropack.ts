// The `.liro` container (SPEC-ENVELOPE-V2 §11): "LIROPACK" ‖ u8(1) ‖ u32(sectionCount) ‖ sections of u8(type) ‖ u64(len) ‖
// bytes. Canonical: types strictly ascending, no duplicates, the envelope section required, unknown types refused; a
// length is checked against the remaining bytes and a per-type cap before anything is taken. No section can hold a key.
import { R, W } from "./codec.js";
import { V2Error } from "./errors.js";
import { MAX_ENVELOPE_BYTES } from "./padding.js";

export const PACK_MAGIC = new TextEncoder().encode("LIROPACK");
export const PACK_VERSION = 1;
export const SECTION = {
  profileHint: 1,
  envelope: 2,
  roster: 3,
  bodyIndex: 4,
  body: 5,
  sidecars: 6,
  migration: 7,
} as const;
export type SectionType = (typeof SECTION)[keyof typeof SECTION];

/** Per-type size caps (bytes); the body is bounded only by the file itself. */
const CAPS: Record<number, number> = {
  1: 4 * 1024,
  2: MAX_ENVELOPE_BYTES,
  3: 16 * 1024 * 1024,
  4: 32 * 1024 * 1024,
  5: Number.MAX_SAFE_INTEGER,
  6: 64 * 1024 * 1024,
  7: 64 * 1024,
};

export interface Pack {
  hint?: Uint8Array;
  envelope: Uint8Array;
  roster?: Uint8Array;
  bodyIndex?: Uint8Array;
  body?: Uint8Array;
  sidecars?: Uint8Array;
  migration?: Uint8Array;
}

const ORDER: Array<[keyof Pack, SectionType]> = [
  ["hint", 1],
  ["envelope", 2],
  ["roster", 3],
  ["bodyIndex", 4],
  ["body", 5],
  ["sidecars", 6],
  ["migration", 7],
];

export function encodePack(p: Pack): Uint8Array {
  const present = ORDER.filter(([k]) => p[k] !== undefined);
  const head = new Uint8Array(PACK_MAGIC.length);
  head.set(PACK_MAGIC);
  const parts: Uint8Array[] = [head, new W().u8(PACK_VERSION).u32(present.length).done()];
  for (const [k, t] of present) {
    const b = p[k] as Uint8Array;
    if (b.length > (CAPS[t] as number)) throw new RangeError(`section ${t} is larger than allowed`);
    parts.push(new W().u8(t).u64(BigInt(b.length)).done(), b);
  }
  const out = new Uint8Array(parts.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of parts) {
    out.set(x, o);
    o += x.length;
  }
  return out;
}

/** The profile hint: untrusted; it suggests which network and contract to check, nothing more. */
export interface ProfileHint {
  network: string;
  contract: Uint8Array;
  roomId: Uint8Array;
  docId: Uint8Array;
}
export const encodeHint = (h: ProfileHint): Uint8Array =>
  new W()
    .str(h.network)
    .fixed(h.contract, 20, "contract")
    .fixed(h.roomId, 32, "roomId")
    .fixed(h.docId, 32, "docId")
    .done();
export function decodeHint(b: Uint8Array): ProfileHint {
  const r = new R(b);
  const h = { network: r.str(64), contract: r.fixed(20), roomId: r.fixed(32), docId: r.fixed(32) };
  r.end();
  return h;
}

export function decodePack(bytes: Uint8Array): Pack {
  if (bytes.length < PACK_MAGIC.length + 5 || !PACK_MAGIC.every((b, i) => bytes[i] === b))
    throw new V2Error("UNSUPPORTED_FORMAT", "not a .liro file");
  const r = new R(bytes.subarray(PACK_MAGIC.length));
  if (r.u8() !== PACK_VERSION) throw new V2Error("UNSUPPORTED_FORMAT", "unsupported .liro version");
  const count = r.count(7, "sections");
  const pack: Partial<Record<keyof Pack, Uint8Array>> = {};
  let lastType = 0;
  let offset = PACK_MAGIC.length + 5;
  for (let i = 0; i < count; i++) {
    const t = r.u8();
    const len = r.u64();
    offset += 9;
    const key = ORDER.find(([, type]) => type === t)?.[0];
    if (key === undefined) throw new V2Error("MALFORMED", "unknown section type");
    if (t <= lastType)
      throw new V2Error(
        "NON_CANONICAL",
        "sections must be in strictly ascending order, without repeats",
      );
    lastType = t;
    if (len > BigInt(CAPS[t] as number))
      throw new V2Error("TOO_LARGE", "a section is larger than allowed");
    if (len > BigInt(bytes.length - offset))
      throw new V2Error("MALFORMED", "a section is longer than the file");
    const n = Number(len);
    pack[key] = bytes.subarray(offset, offset + n); // a view: the body is never copied
    offset += n;
    r.skip(n);
  }
  r.end();
  if (!pack.envelope) throw new V2Error("MALFORMED", "a .liro file needs an envelope section");
  return pack as Pack;
}

/** Random-access bytes: a `Blob`, a file handle, a buffer. `read(start, end)` returns bytes `[start, end)`. */
export interface PackSource {
  size: number;
  read(start: number, end: number): Promise<Uint8Array>;
}

/**
 * Reads a `.liro` container without loading it: the small sections are read whole (each under its cap), and the body is
 * returned as a byte range of the source, to be streamed by the caller. The same rules as `decodePack`: magic, version,
 * ascending distinct section types, the envelope required, caps and lengths checked before a byte is taken.
 */
export async function readPackStreaming(src: PackSource): Promise<{
  pack: Omit<Pack, "body">;
  body?: { start: number; length: number };
}> {
  const head = PACK_MAGIC.length + 5;
  if (src.size < head) throw new V2Error("UNSUPPORTED_FORMAT", "not a .liro file");
  const h = await src.read(0, head);
  if (!PACK_MAGIC.every((b, i) => h[i] === b))
    throw new V2Error("UNSUPPORTED_FORMAT", "not a .liro file");
  const r = new R(h.subarray(PACK_MAGIC.length));
  if (r.u8() !== PACK_VERSION) throw new V2Error("UNSUPPORTED_FORMAT", "unsupported .liro version");
  const count = r.count(7, "sections");
  const pack: Partial<Record<keyof Pack, Uint8Array>> = {};
  let body: { start: number; length: number } | undefined;
  let lastType = 0;
  let at = head;
  for (let i = 0; i < count; i++) {
    if (at + 9 > src.size) throw new V2Error("MALFORMED", "a section is longer than the file");
    const sh = new R(await src.read(at, at + 9));
    const t = sh.u8();
    const len = sh.u64();
    at += 9;
    const key = ORDER.find(([, type]) => type === t)?.[0];
    if (key === undefined) throw new V2Error("MALFORMED", "unknown section type");
    if (t <= lastType)
      throw new V2Error(
        "NON_CANONICAL",
        "sections must be in strictly ascending order, without repeats",
      );
    lastType = t;
    if (len > BigInt(CAPS[t] as number))
      throw new V2Error("TOO_LARGE", "a section is larger than allowed");
    if (len > BigInt(src.size - at))
      throw new V2Error("MALFORMED", "a section is longer than the file");
    const n = Number(len);
    if (t === SECTION.body) body = { start: at, length: n };
    else pack[key] = await src.read(at, at + n);
    at += n;
  }
  if (at !== src.size) throw new V2Error("MALFORMED", "bytes after the last section");
  if (!pack.envelope) throw new V2Error("MALFORMED", "a .liro file needs an envelope section");
  return { pack: pack as Omit<Pack, "body">, ...(body ? { body } : {}) };
}
