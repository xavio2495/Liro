// The public way to seal and open a body (SPEC-ENVELOPE-V2 §3.4, §5.3). `openBody` derives the key schedule and checks the
// key commitment in constant time BEFORE any chunk is decrypted, so a non-committing AEAD cannot be used to present one
// ciphertext under two keys. `openStream` and `sealStream` stay internal: nothing outside this package opens a body
// without the commitment check.
import { gcmDecrypt } from "../native.js";
import { concat, wipe } from "./crypto.js";
import { V2Error } from "./errors.js";
import { CHUNK_SIZE, GCM_TAG } from "./padding.js";
import { type BodySchedule, bodySchedule, checkBodyCommit } from "./schedule.js";
import {
  type OpenOptions,
  openStream,
  type SealedStream,
  sealStream,
  streamNonce,
} from "./stream.js";

export interface SealBodyInput {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  salt16: Uint8Array;
  /** The padded bundle plaintext. */
  plaintext: Uint8Array;
  chunkSize?: number;
  /** For tests: receives the derived schedule, to check that it is wiped. */
  onSchedule?: (s: BodySchedule) => void;
}

export interface SealedBody extends SealedStream {
  bodyCommit: Uint8Array;
}

export async function sealBody(i: SealBodyInput): Promise<SealedBody> {
  const s = bodySchedule(i.dek, i.bodyCtx, i.salt16);
  i.onSchedule?.(s);
  try {
    const sealed = await sealStream(
      i.plaintext,
      { encKey: s.encKey, noncePrefix: s.noncePrefix, bodyCtx: i.bodyCtx },
      i.chunkSize,
    );
    return { ...sealed, bodyCommit: s.bodyCommit.slice() };
  } finally {
    wipe(s.encKey, s.noncePrefix, s.bodyCommit);
  }
}

export interface OpenBodyInput extends Pick<OpenOptions, "onChunk" | "decrypt"> {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  salt16: Uint8Array;
  /** From the signed manifest. */
  bodyCommit: Uint8Array;
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  chunkCount: number;
  expectedRoot: Uint8Array;
  chunkSize?: number;
  onSchedule?: (s: BodySchedule) => void;
}

/** The two values a decryptor needs for one stream: what a page receives from the bridge in place of the DEK. */
export interface KeySchedule {
  encKey: Uint8Array;
  noncePrefix: Uint8Array;
}

/**
 * Decrypts a body with a key schedule instead of the DEK, for a holder that was handed the schedule by whoever checked the key
 * commitment (the local signer, which keeps the DEK). The commitment is NOT checked here: it cannot be without the DEK, so the
 * caller's trust in whoever derived the schedule is exactly its trust in them for the DEK. Everything else is as `openBody`.
 */
export async function openBodyWithKeys(i: {
  keys: KeySchedule;
  bodyCtx: Uint8Array;
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  chunkCount: number;
  expectedRoot: Uint8Array;
  chunkSize?: number;
  onChunk?: OpenOptions["onChunk"];
  decrypt?: OpenOptions["decrypt"];
}): Promise<Uint8Array[]> {
  return openStream(
    i.chunks,
    { encKey: i.keys.encKey, noncePrefix: i.keys.noncePrefix, bodyCtx: i.bodyCtx },
    {
      chunkCount: i.chunkCount,
      expectedRoot: i.expectedRoot,
      ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
      ...(i.onChunk ? { onChunk: i.onChunk } : {}),
      ...(i.decrypt ? { decrypt: i.decrypt } : {}),
    },
  );
}

/** Commitment first, then the chunks. Returns plaintext chunks only after the last chunk and the root verify (or [] with a sink). */
export async function openBody(i: OpenBodyInput): Promise<Uint8Array[]> {
  if (!checkBodyCommit(i.bodyCommit, i.dek, i.bodyCtx, i.salt16)) {
    throw new V2Error(
      "KEY_COMMITMENT_MISMATCH",
      "the key does not match the document's key commitment",
    );
  }
  const s = bodySchedule(i.dek, i.bodyCtx, i.salt16);
  i.onSchedule?.(s);
  try {
    return await openBodyWithKeys({
      keys: s,
      bodyCtx: i.bodyCtx,
      chunks: i.chunks,
      chunkCount: i.chunkCount,
      expectedRoot: i.expectedRoot,
      ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
      ...(i.onChunk ? { onChunk: i.onChunk } : {}),
      ...(i.decrypt ? { decrypt: i.decrypt } : {}),
    });
  } finally {
    wipe(s.encKey, s.noncePrefix, s.bodyCommit);
  }
}

/**
 * Decrypts the first chunks of a body (enough to cover its header) after the key commitment checks, WITHOUT the chunk root:
 * every chunk is authenticated under the committed key with its position and last-flag, so it is the sender's chunk i of n,
 * but a missing or swapped later chunk is only found by `openBody`. Callers label the result "checked against the file", never
 * "verified". `chunks` are the ciphertext chunks 0..k, in order.
 */
export async function openLeadingChunks(i: {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  salt16: Uint8Array;
  bodyCommit: Uint8Array;
  chunkCount: number;
  chunks: readonly Uint8Array[];
  chunkSize?: number;
}): Promise<Uint8Array> {
  if (!checkBodyCommit(i.bodyCommit, i.dek, i.bodyCtx, i.salt16)) {
    throw new V2Error(
      "KEY_COMMITMENT_MISMATCH",
      "the key does not match the document's key commitment",
    );
  }
  const s = bodySchedule(i.dek, i.bodyCtx, i.salt16);
  try {
    return await openLeadingChunksWithKeys({
      keys: s,
      bodyCtx: i.bodyCtx,
      chunkCount: i.chunkCount,
      chunks: i.chunks,
      ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
    });
  } finally {
    wipe(s.encKey, s.noncePrefix, s.bodyCommit);
  }
}

/** `openLeadingChunks` for a holder of a key schedule (see `openBodyWithKeys`: the commitment is the deriver's to check). */
export async function openLeadingChunksWithKeys(i: {
  keys: KeySchedule;
  bodyCtx: Uint8Array;
  chunkCount: number;
  chunks: readonly Uint8Array[];
  chunkSize?: number;
}): Promise<Uint8Array> {
  if (i.chunks.length < 1 || i.chunks.length > i.chunkCount)
    throw new V2Error("MALFORMED", "the leading chunks do not fit the announced chunk count");
  const full = (i.chunkSize ?? CHUNK_SIZE) + GCM_TAG;
  const out: Uint8Array[] = [];
  for (let k = 0; k < i.chunks.length; k++) {
    const ct = i.chunks[k] as Uint8Array;
    const last = k === i.chunkCount - 1;
    if (ct.length > full || ct.length <= GCM_TAG || (!last && ct.length !== full))
      throw new V2Error("MALFORMED", "a chunk has the wrong size", { chunk: k });
    try {
      out.push(
        await gcmDecrypt(i.keys.encKey, streamNonce(i.keys.noncePrefix, k, last), i.bodyCtx, ct),
      );
    } catch {
      throw new V2Error("CHUNK_AUTH_FAILED", "a chunk failed authentication", { chunk: k });
    }
  }
  return concat(...out);
}

/**
 * Decrypts the chunks that cover the plaintext byte range `[start, end)` and hands exactly those bytes to `onData`, after the
 * key commitment checks. `chunks` start at chunk `firstChunk(start)` and run in order for as long as the range needs them.
 * Each chunk is authenticated under the committed key with its own position and last-flag, so every byte delivered is the
 * sender's byte at that place; whole-body properties (the Merkle root, other files) are NOT checked: a caller that wants to
 * say more checks a hash of what it delivered against a signed value.
 */
export async function openByteRange(i: {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  salt16: Uint8Array;
  bodyCommit: Uint8Array;
  chunkCount: number;
  start: number;
  end: number;
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  onData: (piece: Uint8Array) => void | Promise<void>;
  chunkSize?: number;
}): Promise<void> {
  if (!checkBodyCommit(i.bodyCommit, i.dek, i.bodyCtx, i.salt16)) {
    throw new V2Error(
      "KEY_COMMITMENT_MISMATCH",
      "the key does not match the document's key commitment",
    );
  }
  const s = bodySchedule(i.dek, i.bodyCtx, i.salt16);
  try {
    await openByteRangeWithKeys({
      keys: s,
      bodyCtx: i.bodyCtx,
      chunkCount: i.chunkCount,
      start: i.start,
      end: i.end,
      chunks: i.chunks,
      onData: i.onData,
      ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
    });
  } finally {
    wipe(s.encKey, s.noncePrefix, s.bodyCommit);
  }
}

/** `openByteRange` for a holder of a key schedule (see `openBodyWithKeys`: the commitment is the deriver's to check). */
export async function openByteRangeWithKeys(i: {
  keys: KeySchedule;
  bodyCtx: Uint8Array;
  chunkCount: number;
  start: number;
  end: number;
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  onData: (piece: Uint8Array) => void | Promise<void>;
  chunkSize?: number;
}): Promise<void> {
  const size = i.chunkSize ?? CHUNK_SIZE;
  if (!(i.start >= 0 && i.end >= i.start))
    throw new V2Error("MALFORMED", "the byte range is not valid");
  if (i.end === i.start) return;
  const first = Math.floor(i.start / size);
  const lastNeeded = Math.floor((i.end - 1) / size);
  if (lastNeeded >= i.chunkCount)
    throw new V2Error("MALFORMED", "the byte range is past the end of the body");
  const full = size + GCM_TAG;
  let k = first;
  for await (const ct of i.chunks as AsyncIterable<Uint8Array>) {
    if (k > lastNeeded) break;
    const last = k === i.chunkCount - 1;
    if (ct.length > full || ct.length <= GCM_TAG || (!last && ct.length !== full))
      throw new V2Error("MALFORMED", "a chunk has the wrong size", { chunk: k });
    let pt: Uint8Array;
    try {
      pt = await gcmDecrypt(i.keys.encKey, streamNonce(i.keys.noncePrefix, k, last), i.bodyCtx, ct);
    } catch {
      throw new V2Error("CHUNK_AUTH_FAILED", "a chunk failed authentication", { chunk: k });
    }
    const from = Math.max(0, i.start - k * size);
    const to = Math.min(pt.length, i.end - k * size);
    if (to > from) await i.onData(pt.subarray(from, to));
    k++;
  }
  if (k <= lastNeeded) throw new V2Error("TRUNCATED", "the chunks ended before the range did");
}
