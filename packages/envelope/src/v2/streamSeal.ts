// Sealing a body that is not in memory (SPEC-ENVELOPE-V2 §5, §6): the bundle prefix, then each file's bytes as they are read,
// then zero padding, cut into 1 MiB chunks and encrypted one at a time. Each ciphertext chunk goes to a sink (an upload, a file in
// OPFS) and only the 32-byte leaf is kept, so memory is a couple of chunks whatever the size. The result is byte-for-byte the same
// as `sealBody` over the whole plaintext (a test compares them).

import { gcmEncrypt } from "../native.js";
import type { KeySchedule } from "./body.js";
import { concat, u32, wipe } from "./bytes.js";
import { chunkLeaf, indexHash, merkleRoot } from "./chunkTree.js";
import { V2Error } from "./errors.js";
import { CHUNK_SIZE, GCM_TAG } from "./padding.js";
import { bodySchedule } from "./schedule.js";
import { streamNonce } from "./stream.js";

export interface StreamSealInput {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  salt16: Uint8Array;
  /** `u32 headerLen ‖ header` from `planBundle`. */
  prefix: Uint8Array;
  /** The files' bytes, in listed order, in pieces of any size. */
  files: AsyncIterable<Uint8Array> | Iterable<Uint8Array>;
  /** Total of the files' sizes announced in the bundle header: the bytes read must match it exactly. */
  dataLength: number;
  /** Total padded plaintext length from `planBundle`: it fixes the chunk count and the last flag. */
  paddedLength: number;
  /** Receives each ciphertext chunk in order. A throw stops the seal. */
  onChunk: (ciphertext: Uint8Array, index: number) => void | Promise<void>;
  chunkSize?: number;
}

export interface StreamSealResult {
  chunkCount: number;
  leaves: Uint8Array[];
  root: Uint8Array;
  indexHash: Uint8Array;
  bodyCommit: Uint8Array;
  sizePadded: number;
}

/**
 * `sealBodyStreaming` for a holder of the body's key schedule (a page that was given the schedule by the local signer, which
 * keeps the DEK). The commitment is the signer's to compute, so it is not in the result.
 */
export async function sealBodyStreamingWithKeys(
  i: Omit<StreamSealInput, "dek" | "salt16"> & { keys: KeySchedule },
): Promise<Omit<StreamSealResult, "bodyCommit">> {
  const chunkSize = i.chunkSize ?? CHUNK_SIZE;
  if (i.paddedLength < i.prefix.length)
    throw new RangeError("the padded length is shorter than the bundle prefix");
  const n = Math.max(1, Math.ceil(i.paddedLength / chunkSize));
  const s = i.keys;
  const leaves: Uint8Array[] = [];
  let produced = 0; // plaintext bytes consumed
  let index = 0;
  let size = 0;
  const buf: Uint8Array[] = [];
  let buffered = 0;

  const flush = async (final: boolean) => {
    while (buffered >= chunkSize || (final && buffered > 0)) {
      const want = Math.min(chunkSize, buffered);
      const merged = concat(...buf);
      buf.length = 0;
      const piece = merged.subarray(0, want);
      const rest = merged.subarray(want);
      if (rest.length) buf.push(rest);
      buffered = rest.length;
      const last = index === n - 1;
      const ct = await gcmEncrypt(
        s.encKey,
        streamNonce(s.noncePrefix, index, last),
        i.bodyCtx,
        piece,
      );
      leaves.push(chunkLeaf(index, ct));
      size += ct.length;
      await i.onChunk(ct, index);
      index++;
      wipe(piece);
    }
  };
  const push = async (b: Uint8Array) => {
    if (b.length === 0) return;
    if (produced + b.length > i.paddedLength)
      throw new V2Error("MALFORMED", "the files are longer than the announced bundle");
    produced += b.length;
    buf.push(b);
    buffered += b.length;
    await flush(false);
  };

  try {
    await push(i.prefix);
    let data = 0;
    for await (const piece of i.files as AsyncIterable<Uint8Array>) {
      data += piece.length;
      if (data > i.dataLength)
        throw new V2Error("MALFORMED", "a file is longer than its recorded size");
      await push(piece);
    }
    if (data !== i.dataLength)
      throw new V2Error("MALFORMED", "a file is shorter than its recorded size");
    // zero padding up to the padded length, in bounded pieces
    for (let left = i.paddedLength - produced; left > 0; left = i.paddedLength - produced) {
      await push(new Uint8Array(Math.min(left, chunkSize)));
    }
    await flush(true);
    if (index !== n)
      throw new V2Error("MALFORMED", "the files are shorter than the announced bundle");
    return {
      chunkCount: n,
      leaves,
      root: merkleRoot(leaves),
      indexHash: indexHash(leaves),
      sizePadded: size,
    };
  } finally {
    void u32;
    void GCM_TAG;
  }
}

export async function sealBodyStreaming(i: StreamSealInput): Promise<StreamSealResult> {
  const s = bodySchedule(i.dek, i.bodyCtx, i.salt16);
  try {
    const { dek: _d, salt16: _s, ...rest } = i;
    const r = await sealBodyStreamingWithKeys({ ...rest, keys: s });
    return { ...r, bodyCommit: s.bodyCommit.slice() };
  } finally {
    wipe(s.encKey, s.noncePrefix, s.bodyCommit);
  }
}
