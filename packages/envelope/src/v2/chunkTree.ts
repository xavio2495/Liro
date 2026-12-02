// The chunk Merkle tree (SPEC-ENVELOPE-V2 §5.2): RFC 6962 shape (split at the largest power of two below n), SHAKE
// hashing with 0x00/0x01 domain bytes, so an interior node can never be presented as a leaf.
import { concat, equalCt, h, u8, u32 } from "./crypto.js";

export const chunkLeaf = (index: number, ciphertext: Uint8Array): Uint8Array =>
  h("CHUNK", u8(0x00), u32(index), ciphertext);
export const chunkNode = (left: Uint8Array, right: Uint8Array): Uint8Array =>
  h("CHUNK_NODE", u8(0x01), left, right);

const split = (n: number): number => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};

export function merkleRoot(leaves: readonly Uint8Array[], node = chunkNode): Uint8Array {
  const n = leaves.length;
  if (n === 0) throw new RangeError("a tree needs at least one leaf");
  if (n === 1) return leaves[0] as Uint8Array;
  const k = split(n);
  return node(merkleRoot(leaves.slice(0, k), node), merkleRoot(leaves.slice(k), node));
}

export type PathStep = { side: "L" | "R"; hash: Uint8Array };

/** Sibling hashes from the leaf up; `side` is where the sibling sits. */
export function merklePath(
  leaves: readonly Uint8Array[],
  index: number,
  node = chunkNode,
): PathStep[] {
  const n = leaves.length;
  if (!Number.isInteger(index) || index < 0 || index >= n)
    throw new RangeError("leaf index out of range");
  if (n === 1) return [];
  const k = split(n);
  if (index < k)
    return [
      ...merklePath(leaves.slice(0, k), index, node),
      { side: "R", hash: merkleRoot(leaves.slice(k), node) },
    ];
  return [
    ...merklePath(leaves.slice(k), index - k, node),
    { side: "L", hash: merkleRoot(leaves.slice(0, k), node) },
  ];
}

export function verifyPath(
  leaf: Uint8Array,
  path: readonly PathStep[],
  root: Uint8Array,
  node = chunkNode,
): boolean {
  let cur = leaf;
  for (const s of path) cur = s.side === "R" ? node(cur, s.hash) : node(s.hash, cur);
  return equalCt(cur, root);
}

/** Hash of the index blob (the concatenated 32-byte leaves), checked before ranged reads use it. */
export const indexHash = (leaves: readonly Uint8Array[]): Uint8Array =>
  h("CHUNK_INDEX", concat(...leaves));
