// The chunk root of a body that is read, not held: each ciphertext chunk is hashed as it arrives and only the 32-byte leaves
// are kept. This is what the Verify page uses for the body inside a `.liro` file of any size.
import { chunkLeaf, merkleRoot } from "./chunkTree.js";
import { V2Error } from "./errors.js";
import { CHUNK_SIZE, GCM_TAG } from "./padding.js";

export interface BodyDigest {
  chunkCount: number;
  sizePadded: number;
  root: Uint8Array;
}

/**
 * Reads `length` bytes from `read(start, end)` in wire-size chunks (1 MiB plus the tag; the last may be shorter) and returns
 * their Merkle root. A body of no chunks, or a last chunk with no content, is refused.
 */
export async function digestBody(
  read: (start: number, end: number) => Promise<Uint8Array>,
  length: number,
  chunkSize = CHUNK_SIZE,
): Promise<BodyDigest> {
  const wire = chunkSize + GCM_TAG;
  if (length <= GCM_TAG) throw new V2Error("MALFORMED", "the body is too short");
  const leaves: Uint8Array[] = [];
  for (let at = 0, i = 0; at < length; at += wire, i++) {
    const end = Math.min(length, at + wire);
    const ct = await read(at, end);
    if (ct.length !== end - at) throw new V2Error("TRUNCATED", "the body ended early");
    if (ct.length <= GCM_TAG) throw new V2Error("MALFORMED", "the last chunk has no content");
    leaves.push(chunkLeaf(i, ct));
  }
  return { chunkCount: leaves.length, sizePadded: length, root: merkleRoot(leaves) };
}
