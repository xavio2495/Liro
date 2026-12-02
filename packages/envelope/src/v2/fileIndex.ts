// The file index sidecar (SPEC-ENVELOPE-V2 §6.1, kind 3): the bundle prefix (`u32 headerLen ‖ header`) sealed on its own, so a
// page can list names and sizes after unlocking without downloading the body. It is provisional until the body is opened:
// then its bytes must equal the body's own prefix and the rest must be zero.

import { type BundleHeader, decodeBundlePrefix } from "./bundle.js";
import { equalCt, wipe } from "./bytes.js";
import { V2Error } from "./errors.js";
import { CHUNK_SIZE, INDEX_CLASSES, indexClass } from "./padding.js";
import { fileIndexSchedule } from "./schedule.js";
import { openStream, type SealedStream, sealStream } from "./stream.js";

/** The padded plaintext of the index: the prefix, zero-filled to its coarse size class (the size is public). */
export function fileIndexPlain(prefix: Uint8Array): Uint8Array {
  const cls = indexClass(prefix.length);
  if (cls === null) throw new V2Error("TOO_LARGE", "the file list is too long for a file index");
  const out = new Uint8Array(cls);
  out.set(prefix);
  return out;
}

export interface SealedFileIndex extends SealedStream {
  sizePadded: number;
}

export async function sealFileIndex(i: {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  prefix: Uint8Array;
  chunkSize?: number;
}): Promise<SealedFileIndex> {
  const s = fileIndexSchedule(i.dek, i.bodyCtx);
  try {
    return await sealFileIndexWithKeys({
      keys: s,
      bodyCtx: i.bodyCtx,
      prefix: i.prefix,
      ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
    });
  } finally {
    wipe(s.encKey, s.noncePrefix);
  }
}

/** `sealFileIndex` for a holder of the index's key schedule (a page, with keys from the local signer). */
export async function sealFileIndexWithKeys(i: {
  keys: { encKey: Uint8Array; noncePrefix: Uint8Array };
  bodyCtx: Uint8Array;
  prefix: Uint8Array;
  chunkSize?: number;
}): Promise<SealedFileIndex> {
  const sealed = await sealStream(
    fileIndexPlain(i.prefix),
    { encKey: i.keys.encKey, noncePrefix: i.keys.noncePrefix, bodyCtx: i.bodyCtx },
    i.chunkSize,
  );
  return { ...sealed, sizePadded: sealed.chunks.reduce((n, c) => n + c.length, 0) };
}

export interface OpenedFileIndex {
  header: BundleHeader;
  /** `u32 headerLen ‖ header`, exactly as it is in the body. */
  prefix: Uint8Array;
}

/** Opens the index: every chunk and the chunk root verify, the header parses, and the padding is zero. */
export async function openFileIndex(i: {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  chunkCount: number;
  root: Uint8Array;
  chunkSize?: number;
}): Promise<OpenedFileIndex> {
  const s = fileIndexSchedule(i.dek, i.bodyCtx);
  try {
    return await openFileIndexWithKeys({
      keys: s,
      bodyCtx: i.bodyCtx,
      chunks: i.chunks,
      chunkCount: i.chunkCount,
      root: i.root,
      ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
    });
  } finally {
    wipe(s.encKey, s.noncePrefix);
  }
}

/** `openFileIndex` for a holder of the index's key schedule (what a page gets from the local signer instead of the DEK). */
export async function openFileIndexWithKeys(i: {
  keys: { encKey: Uint8Array; noncePrefix: Uint8Array };
  bodyCtx: Uint8Array;
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  chunkCount: number;
  root: Uint8Array;
  chunkSize?: number;
}): Promise<OpenedFileIndex> {
  const plain = await openStream(
    i.chunks,
    { encKey: i.keys.encKey, noncePrefix: i.keys.noncePrefix, bodyCtx: i.bodyCtx },
    {
      chunkCount: i.chunkCount,
      expectedRoot: i.root,
      chunkSize: i.chunkSize ?? CHUNK_SIZE,
    },
  );
  const all = new Uint8Array(plain.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of plain) {
    all.set(p, o);
    o += p.length;
  }
  if (!INDEX_CLASSES.some((c) => c === all.length))
    throw new V2Error("MALFORMED", "the file index is not one of the allowed sizes");
  const { header, prefixLength } = decodeBundlePrefix(all);
  if (indexClass(prefixLength) !== all.length)
    throw new V2Error("MALFORMED", "the file index is not padded to its size class");
  if (!all.subarray(prefixLength).every((b) => b === 0))
    throw new V2Error("PADDING_NOT_ZERO", "the file index padding is not all zero");
  return { header, prefix: all.slice(0, prefixLength) };
}

/** The consistency rule: the opened body must begin with exactly the index's prefix. */
export function checkAgainstBody(indexPrefix: Uint8Array, bodyPlaintext: Uint8Array): void {
  if (
    bodyPlaintext.length < indexPrefix.length ||
    !equalCt(bodyPlaintext.subarray(0, indexPrefix.length), indexPrefix)
  )
    throw new V2Error("MALFORMED", "the file list does not match the file");
}
