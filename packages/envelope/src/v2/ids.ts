// Identifiers and contexts (SPEC-ENVELOPE-V2 §3.1, §3.2).
import { domain } from "../domains.js";
import { concat, h, keccak256, u8, u64 } from "./crypto.js";

const te = new TextEncoder();

/**
 * The epoch-0 document id: keccak256(DOC_ID_DOMAIN ‖ roomId ‖ manifestHash), three 32-byte words, with
 * DOC_ID_DOMAIN = keccak256("liro/v2/doc-id"). It is NOT a field of the epoch-0 manifest (SPEC-CONTRACT-V2 §2.2 step 8).
 */
export function docIdEpoch0(roomId: Uint8Array, manifestHash: Uint8Array): Uint8Array {
  if (roomId.length !== 32 || manifestHash.length !== 32)
    throw new RangeError("roomId and manifestHash are 32 bytes");
  return keccak256(concat(keccak256(te.encode(domain("DOC_ID"))), roomId, manifestHash));
}

export interface BodyContextInput {
  chainId: string;
  evmChainId: number;
  contract: Uint8Array;
  roomId: Uint8Array;
  /** Not the docId: the epoch-0 docId is derived from a hash that contains bodyCommit (§3.2). */
  docNonce: Uint8Array;
  contentId: Uint8Array;
  bodyAuthor: Uint8Array;
  appId: string;
  purpose: string;
}

/** bodyCtx: bound to chain, EVM chain id, contract, room, document nonce, content, author, app, purpose; not to the epoch. */
export function bodyCtx(i: BodyContextInput): Uint8Array {
  if (i.contract.length !== 20) throw new RangeError("contract is 20 bytes");
  if (i.roomId.length !== 32) throw new RangeError("roomId is 32 bytes");
  if (i.docNonce.length !== 16) throw new RangeError("docNonce is 16 bytes");
  if (i.contentId.length !== 16) throw new RangeError("contentId is 16 bytes");
  if (i.bodyAuthor.length !== 32) throw new RangeError("bodyAuthor is 32 bytes");
  return h(
    "BODY_CTX",
    te.encode(i.chainId),
    u64(BigInt(i.evmChainId)),
    i.contract,
    i.roomId,
    i.docNonce,
    i.contentId,
    i.bodyAuthor,
    te.encode(i.appId),
    te.encode(i.purpose),
  );
}

export interface DocContextInput {
  chainId: string;
  evmChainId: number;
  contract: Uint8Array;
  roomId: Uint8Array;
  docNonce: Uint8Array;
  epoch: bigint;
  signerHash: Uint8Array;
  /** The committed member root (keccak of depth and tree root), as written in the manifest. */
  memberRoot: Uint8Array;
  bodyCommit: Uint8Array;
  privacyMode: 0 | 1;
  prevManifestHash: Uint8Array;
}

/** docCtx: bound into every wrap; it contains the member root, the body commitment and the previous manifest hash. */
export function docCtx(i: DocContextInput): Uint8Array {
  return h(
    "CONTEXT",
    te.encode(i.chainId),
    u64(BigInt(i.evmChainId)),
    i.contract,
    i.roomId,
    i.docNonce,
    u64(i.epoch),
    i.signerHash,
    i.memberRoot,
    i.bodyCommit,
    u8(i.privacyMode),
    i.prevManifestHash,
  );
}
