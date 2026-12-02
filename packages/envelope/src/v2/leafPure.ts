// The leaf and the link commitment of the member tree (SPEC-ENVELOPE-V2 §7.2) with nothing but the noble hashes behind
// them, so a service that imports only `@liro/envelope/pure` (the gateway) can compute a link's leaf itself. `members.ts`
// re-exports these: there is one implementation, and the frozen leaf vectors test it.
import { keccak_256 } from "@noble/hashes/sha3.js";
import { domain } from "../domains.js";
import { concat, u8, u64 } from "./bytes.js";
import { hashPure } from "./hash.js";

const LEAF_TAG = new TextEncoder().encode(domain("LEAF"));

export const LEAF_KIND = { member: 1, link: 2, dummy: 3 } as const;
export type LeafKind = (typeof LEAF_KIND)[keyof typeof LEAF_KIND];

/** Link commitment: H("liro/v2/link-commit", linkId, H("liro/v2/fetch-hash", fetchToken)). */
export function linkCommit(linkId: Uint8Array, fetchToken: Uint8Array): Uint8Array {
  if (linkId.length !== 16) throw new RangeError("linkId is 16 bytes");
  return hashPure("LINK_COMMIT", linkId, hashPure("FETCH_HASH", fetchToken));
}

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
  return keccak_256(concat(u8(0x00), LEAF_TAG, u8(kind), commit, u64(expiresAt), account20));
}
