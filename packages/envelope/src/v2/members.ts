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

export * from "./tree.js";
