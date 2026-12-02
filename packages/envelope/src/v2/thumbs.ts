// Thumbnail sidecars (SPEC-ENVELOPE-V2 §6.2, kind 2): a small preview of one file, sealed under the DEK and committed by the
// manifest. The image bytes are untrusted input to a decoder: this module only frames them; it never decodes an image.
import { wipe } from "./bytes.js";
import { R, W } from "./codec.js";
import { V2Error } from "./errors.js";
import { GCM_TAG, THUMB_CLASSES } from "./padding.js";
import { thumbnailSchedule } from "./schedule.js";
import { openStream, type SealedStream, sealStream } from "./stream.js";

export const THUMB_FORMAT = { webp: 1, jpeg: 2, png: 3 } as const;
export type ThumbFormat = (typeof THUMB_FORMAT)[keyof typeof THUMB_FORMAT];
export const THUMB_MAX_SIDE = 512;
const HEAD = 10;

export interface Thumb {
  format: ThumbFormat;
  width: number;
  height: number;
  bytes: Uint8Array;
}

const bad = (m: string) => new V2Error("MALFORMED", m);
const classOf = (n: number): number | null => THUMB_CLASSES.find((c) => c >= n) ?? null;

export function validateThumb(t: Thumb): void {
  if (t.format !== 1 && t.format !== 2 && t.format !== 3) throw bad("unknown preview format");
  for (const d of [t.width, t.height])
    if (!Number.isInteger(d) || d < 1 || d > THUMB_MAX_SIDE)
      throw bad("a preview is 1 to 512 pixels on a side");
  if (t.bytes.length < 1) throw bad("a preview has an image");
  if (classOf(HEAD + t.bytes.length) === null)
    throw new V2Error("TOO_LARGE", "the preview is too large");
}

/** The padded plaintext of a preview. */
export function encodeThumb(t: Thumb): Uint8Array {
  validateThumb(t);
  const body = new W().u8(1).u8(t.format).u16(t.width).u16(t.height).u32(t.bytes.length).done();
  const out = new Uint8Array(classOf(HEAD + t.bytes.length) as number);
  out.set(body);
  out.set(t.bytes, HEAD);
  return out;
}

export function decodeThumb(plain: Uint8Array): Thumb {
  if (!THUMB_CLASSES.some((c) => c === plain.length))
    throw bad("a preview is not one of the allowed sizes");
  const r = new R(plain);
  if (r.u8() !== 1) throw new V2Error("UNSUPPORTED_FORMAT", "unknown preview version");
  const format = r.u8() as ThumbFormat;
  const width = r.u16();
  const height = r.u16();
  const len = r.u32();
  if (len > plain.length - HEAD) throw bad("the preview is longer than its block");
  const t: Thumb = { format, width, height, bytes: plain.slice(HEAD, HEAD + len) };
  validateThumb(t);
  if (classOf(HEAD + len) !== plain.length) throw bad("the preview is not in its size class");
  if (!plain.subarray(HEAD + len).every((b) => b === 0))
    throw new V2Error("PADDING_NOT_ZERO", "the preview padding is not all zero");
  return t;
}

/** Ciphertext size of a preview of the given plaintext class. */
export const thumbSizePadded = (plainClass: number): number => plainClass + GCM_TAG;
export { isThumbSize, THUMB_CLASSES } from "./padding.js";

export interface SealedThumb extends SealedStream {
  sizePadded: number;
}

export async function sealThumb(i: {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  /** The file's index in the bundle. */
  index: number;
  thumb: Thumb;
}): Promise<SealedThumb> {
  const s = thumbnailSchedule(i.dek, i.bodyCtx, i.index);
  try {
    return await sealThumbWithKeys({ keys: s, bodyCtx: i.bodyCtx, thumb: i.thumb });
  } finally {
    wipe(s.encKey, s.noncePrefix);
  }
}

/** `sealThumb` for a holder of that preview's key schedule. */
export async function sealThumbWithKeys(i: {
  keys: { encKey: Uint8Array; noncePrefix: Uint8Array };
  bodyCtx: Uint8Array;
  thumb: Thumb;
}): Promise<SealedThumb> {
  const sealed = await sealStream(encodeThumb(i.thumb), {
    encKey: i.keys.encKey,
    noncePrefix: i.keys.noncePrefix,
    bodyCtx: i.bodyCtx,
  });
  return { ...sealed, sizePadded: sealed.chunks.reduce((n, c) => n + c.length, 0) };
}

/** Opens one preview: tags, chunk root and the plaintext rules. Throws on any failure (the caller drops that preview). */
export async function openThumb(i: {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  index: number;
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  root: Uint8Array;
  chunkCount?: number;
}): Promise<Thumb> {
  const s = thumbnailSchedule(i.dek, i.bodyCtx, i.index);
  try {
    return await openThumbWithKeys({
      keys: s,
      bodyCtx: i.bodyCtx,
      chunks: i.chunks,
      root: i.root,
      ...(i.chunkCount !== undefined ? { chunkCount: i.chunkCount } : {}),
    });
  } finally {
    wipe(s.encKey, s.noncePrefix);
  }
}

/** `openThumb` for a holder of that preview's key schedule. */
export async function openThumbWithKeys(i: {
  keys: { encKey: Uint8Array; noncePrefix: Uint8Array };
  bodyCtx: Uint8Array;
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  root: Uint8Array;
  chunkCount?: number;
}): Promise<Thumb> {
  const plain = await openStream(
    i.chunks,
    { encKey: i.keys.encKey, noncePrefix: i.keys.noncePrefix, bodyCtx: i.bodyCtx },
    { chunkCount: i.chunkCount ?? 1, expectedRoot: i.root },
  );
  if (plain.length !== 1) throw bad("a preview is one block");
  return decodeThumb(plain[0] as Uint8Array);
}
