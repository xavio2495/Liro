// The member tree (SPEC-ENVELOPE-V2 §7.2): salted commitments, keccak256 leaves and nodes, leaves sorted and padded
// with dummy leaves to a power of two, Merkle paths checked by index bits and by depth.
import { domain } from "../domains.js";
import { concat, equalCt, h, keccak256, u8, u64 } from "./crypto.js";
import { V2Error } from "./errors.js";

const te = new TextEncoder();
const LEAF_TAG = te.encode(domain("LEAF"));

export const LEAF_KIND = { member: 1, link: 2, dummy: 3 } as const;
export type LeafKind = (typeof LEAF_KIND)[keyof typeof LEAF_KIND];

/** commit_i = H("liro/v2/member", salt_i, address_i, keyHash_i, cardHash_i). */
export function memberCommit(
  salt16: Uint8Array,
  address: string,
  keyHash: Uint8Array,
  cardHash: Uint8Array,
): Uint8Array {
  if (salt16.length !== 16) throw new RangeError("the member salt is 16 bytes");
  if (keyHash.length !== 32 || cardHash.length !== 32)
    throw new RangeError("keyHash and cardHash are 32 bytes");
  return h("MEMBER", salt16, te.encode(address), keyHash, cardHash);
}

/** Link commitment: H("liro/v2/link-commit", linkId, H("liro/v2/fetch-hash", fetchToken)). */
export function linkCommit(linkId: Uint8Array, fetchToken: Uint8Array): Uint8Array {
  if (linkId.length !== 16) throw new RangeError("linkId is 16 bytes");
  return h("LINK_COMMIT", linkId, h("FETCH_HASH", fetchToken));
}

export const dummyCommit = (random32: Uint8Array): Uint8Array => h("DUMMY", random32);

/**
 * leaf = keccak256(0x00 ‖ "liro/v2/leaf" ‖ kind ‖ commit ‖ u64 expiresAt ‖ account20): 74 bytes of preimage.
 * `account20` is the member's 20-byte account (zeros for link and dummy leaves), so `attestAccess` can bind a proof to
 * `msg.sender`; it does not reveal the address in the tree, because `commit` is salted and never published.
 */
export function leafHash(
  kind: LeafKind,
  commit: Uint8Array,
  expiresAt: bigint,
  account20: Uint8Array = new Uint8Array(20),
): Uint8Array {
  if (commit.length !== 32) throw new RangeError("a commitment is 32 bytes");
  if (account20.length !== 20) throw new RangeError("an account is 20 bytes");
  return keccak256(concat(u8(0x00), LEAF_TAG, u8(kind), commit, u64(expiresAt), account20));
}

export const treeNode = (left: Uint8Array, right: Uint8Array): Uint8Array =>
  keccak256(concat(u8(0x01), left, right));

export const compareLeaves = (a: Uint8Array, b: Uint8Array): number => {
  for (let i = 0; i < 32; i++) {
    const d = (a[i] as number) - (b[i] as number);
    if (d !== 0) return d;
  }
  return 0;
};

const isPowerOfTwo = (n: number) => n >= 1 && (n & (n - 1)) === 0;
const nextPowerOfTwo = (n: number) => {
  let p = 1;
  while (p < n) p *= 2;
  return p;
};

/**
 * Sorts the real leaves ascending and pads with `dummies` (taken in order, each a dummy leaf) up to the next power of
 * two. Duplicate leaves are rejected: a repeated leaf would be a repeated commitment.
 */
export function padLeaves(
  real: readonly Uint8Array[],
  dummies: readonly Uint8Array[],
): Uint8Array[] {
  const out = [...real].sort(compareLeaves);
  for (let i = 1; i < out.length; i++) {
    if (compareLeaves(out[i - 1] as Uint8Array, out[i] as Uint8Array) === 0)
      throw new V2Error("MALFORMED", "duplicate leaf");
  }
  const extra = nextPowerOfTwo(Math.max(out.length, 1)) - out.length;
  if (dummies.length < extra)
    throw new RangeError(`need ${extra} dummy leaves, got ${dummies.length}`);
  return [...out, ...dummies.slice(0, extra)].sort(compareLeaves);
}

/** The root of a sorted, duplicate-free, power-of-two list of leaves; throws on anything else. */
export function memberRoot(leaves: readonly Uint8Array[]): Uint8Array {
  if (!isPowerOfTwo(leaves.length))
    throw new V2Error("MALFORMED", "the leaf count is not a power of two");
  for (let i = 1; i < leaves.length; i++) {
    if (compareLeaves(leaves[i - 1] as Uint8Array, leaves[i] as Uint8Array) >= 0) {
      throw new V2Error("NON_CANONICAL", "leaves must be strictly ascending");
    }
  }
  let level = [...leaves];
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(treeNode(level[i] as Uint8Array, level[i + 1] as Uint8Array));
    level = next;
  }
  return level[0] as Uint8Array;
}

/** Sibling hashes from the leaf up; the side at each level is given by the bits of the index. */
export function memberPath(leaves: readonly Uint8Array[], index: number): Uint8Array[] {
  if (!isPowerOfTwo(leaves.length))
    throw new V2Error("MALFORMED", "the leaf count is not a power of two");
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length)
    throw new RangeError("leaf index out of range");
  let level = [...leaves];
  let idx = index;
  const out: Uint8Array[] = [];
  while (level.length > 1) {
    out.push(level[idx ^ 1] as Uint8Array);
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(treeNode(level[i] as Uint8Array, level[i + 1] as Uint8Array));
    level = next;
    idx = Math.floor(idx / 2);
  }
  return out;
}

/**
 * What the chain stores and the manifest carries as `memberRoot`: keccak256(u8(depth) ‖ treeRoot), depth = log2(leaves).
 * A proof of any other depth cannot reach it, so an interior node can never be presented as a leaf.
 */
export function memberRootCommitment(leaves: readonly Uint8Array[]): Uint8Array {
  return keccak256(concat(u8(Math.log2(leaves.length)), memberRoot(leaves)));
}

/** Checks the path by index bits AND by depth (log2 of the leaf count): a shorter or longer path never verifies. */
export function verifyMemberPath(
  leaf: Uint8Array,
  index: number,
  path: readonly Uint8Array[],
  leafCount: number,
  root: Uint8Array,
): boolean {
  if (!isPowerOfTwo(leafCount) || index < 0 || index >= leafCount) return false;
  if (path.length !== Math.log2(leafCount)) return false;
  let cur = leaf;
  let idx = index;
  for (const sib of path) {
    cur = idx % 2 === 0 ? treeNode(cur, sib) : treeNode(sib, cur);
    idx = Math.floor(idx / 2);
  }
  return equalCt(cur, root);
}
