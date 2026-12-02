// STREAM body encryption (SPEC-ENVELOPE-V2 §5). Chunk i of n is AES-256-GCM with nonce = noncePrefix(7) ‖ u32(i) ‖
// u8(last), AAD = bodyCtx; the Merkle root over the ciphertext chunks goes into the manifest. Output of `openStream`
// is released only after the last chunk and the root have verified.
import { gcmDecrypt, gcmEncrypt } from "../native.js";
import { chunkLeaf, indexHash, merkleRoot } from "./chunkTree.js";
import { concat, equalCt, u8, u32 } from "./crypto.js";
import { V2Error } from "./errors.js";
import { CHUNK_SIZE, GCM_TAG } from "./padding.js";

export interface StreamKeys {
  encKey: Uint8Array;
  noncePrefix: Uint8Array;
  bodyCtx: Uint8Array;
}

export const streamNonce = (prefix7: Uint8Array, index: number, last: boolean): Uint8Array => {
  if (prefix7.length !== 7) throw new RangeError("the nonce prefix is 7 bytes");
  return concat(prefix7, u32(index), u8(last ? 1 : 0));
};

export interface SealedStream {
  chunks: Uint8Array[];
  leaves: Uint8Array[];
  root: Uint8Array;
  indexHash: Uint8Array;
}

/**
 * Encrypts `plaintext` (already padded) in `chunkSize` pieces. The format fixes chunkSize at 1 MiB; the parameter
 * exists so tests can exercise every boundary at small sizes with the same code.
 */
export async function sealStream(
  plaintext: Uint8Array,
  keys: StreamKeys,
  chunkSize = CHUNK_SIZE,
): Promise<SealedStream> {
  if (plaintext.length === 0)
    throw new RangeError("a stream has at least one byte (the bundle header guarantees it)");
  const n = Math.ceil(plaintext.length / chunkSize);
  if (n > 0xffff_ffff) throw new RangeError("too many chunks");
  const chunks: Uint8Array[] = [];
  for (let i = 0; i < n; i++) {
    const part = plaintext.subarray(i * chunkSize, Math.min(plaintext.length, (i + 1) * chunkSize));
    chunks.push(
      await gcmEncrypt(
        keys.encKey,
        streamNonce(keys.noncePrefix, i, i === n - 1),
        keys.bodyCtx,
        part,
      ),
    );
  }
  const leaves = chunks.map((c, i) => chunkLeaf(i, c));
  return { chunks, leaves, root: merkleRoot(leaves), indexHash: indexHash(leaves) };
}

export interface OpenOptions {
  /**
   * A sink: called with each decrypted chunk as it verifies (write to a temporary file, rename after success). When
   * given, plaintext is not kept in memory and `openStream` resolves to an empty list. Everything a sink has seen is
   * PROVISIONAL until the promise resolves; on rejection the caller deletes it.
   */
  onChunk?: (plaintext: Uint8Array, index: number) => void | Promise<void>;
  /** For tests: replaces the AES-GCM decryption (to count calls). */
  decrypt?: typeof gcmDecrypt;
  /** From the signed manifest. */
  chunkCount: number;
  expectedRoot: Uint8Array;
  chunkSize?: number;
}

/**
 * Decrypts every chunk, in order, and returns the plaintext chunks ONLY after the last chunk (flagged `last`) and the
 * Merkle root have both verified. Stops at the first failure with a typed error; nothing partial is returned.
 */
export async function openStream(
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>,
  keys: StreamKeys,
  o: OpenOptions,
): Promise<Uint8Array[]> {
  const chunkSize = o.chunkSize ?? CHUNK_SIZE;
  const full = chunkSize + GCM_TAG;
  const decrypt = o.decrypt ?? gcmDecrypt;
  const out: Uint8Array[] = [];
  const leaves: Uint8Array[] = [];
  let i = 0;
  for await (const ct of chunks as AsyncIterable<Uint8Array>) {
    if (i >= o.chunkCount)
      throw new V2Error("MALFORMED", "more chunks than the manifest announces", { chunk: i });
    const last = i === o.chunkCount - 1;
    if (ct.length > full || ct.length <= GCM_TAG || (!last && ct.length !== full)) {
      throw new V2Error("MALFORMED", "a chunk has the wrong size", { chunk: i });
    }
    let pt: Uint8Array;
    try {
      pt = await decrypt(keys.encKey, streamNonce(keys.noncePrefix, i, last), keys.bodyCtx, ct);
    } catch {
      throw new V2Error("CHUNK_AUTH_FAILED", "a chunk failed authentication", { chunk: i });
    }
    // a failure of the sink is the caller's, not an authentication failure
    if (o.onChunk) await o.onChunk(pt, i);
    else out.push(pt);
    leaves.push(chunkLeaf(i, ct));
    i++;
  }
  if (i !== o.chunkCount) throw new V2Error("TRUNCATED", "the stream ended before the last chunk");
  if (!equalCt(merkleRoot(leaves), o.expectedRoot))
    throw new V2Error("CHUNK_ROOT_MISMATCH", "the chunk root does not match");
  return out;
}
