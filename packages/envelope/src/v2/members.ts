// The member tree (SPEC-ENVELOPE-V2 §7.2): salted commitments, keccak256 leaves and nodes, leaves sorted and padded
// with dummy leaves to a power of two, Merkle paths checked by index bits and by depth.
import { h } from "./crypto.js";

const te = new TextEncoder();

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

export const dummyCommit = (random32: Uint8Array): Uint8Array => h("DUMMY", random32);

export { LEAF_KIND, type LeafKind, leafHash, linkCommit } from "./leafPure.js";
export * from "./tree.js";
