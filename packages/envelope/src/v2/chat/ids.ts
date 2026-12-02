// The names a room chat uses (PLAN-CHAT §3, §5): the group id (from public room facts, so every member computes the same one),
// the mailbox secret of an epoch (from the MLS exporter, so only the group knows it and the relay cannot link it to a room),
// the mailbox id the relay files under (the hash of that secret), and a device's welcome inbox.
import { sha256 } from "@noble/hashes/sha2.js";
import { u64 } from "../bytes.js";
import { W } from "../codec.js";
import { h, kmac } from "../crypto.js";
import { V2Error } from "../errors.js";

const bad = (m: string) => new V2Error("MALFORMED", m);
const need = (b: Uint8Array, n: number, what: string) => {
  if (!(b instanceof Uint8Array) || b.length !== n) throw bad(`${what} is ${n} bytes`);
};

export interface ChatRoom {
  chainId: string;
  evmChainId: number;
  /** the room contract, 20 bytes */
  contract: Uint8Array;
  roomId: Uint8Array;
  /** absent: the room's chat; present: one document's chat */
  docId?: Uint8Array;
}

/** `H("liro/v2/chat-group", chainId, u64 evmChainId, contract, roomId, docId or empty)`. */
export function chatGroupId(r: ChatRoom): Uint8Array {
  if (!r.chainId) throw bad("a chat names its chain");
  if (!Number.isSafeInteger(r.evmChainId) || r.evmChainId < 1)
    throw bad("a chat names its EVM chain");
  need(r.contract, 20, "contract");
  need(r.roomId, 32, "roomId");
  if (r.docId !== undefined) need(r.docId, 32, "docId");
  return h(
    "CHAT_GROUP",
    new TextEncoder().encode(r.chainId),
    u64(BigInt(r.evmChainId)),
    r.contract,
    r.roomId,
    r.docId ?? new Uint8Array(0),
  );
}

/** The secret of one epoch's mailbox: `KMAC256(MLS exporter, u64 epoch, 256 bits, "liro/v2/chat-mailbox")`. */
export function chatMailboxSecret(exporter: Uint8Array, epoch: bigint): Uint8Array {
  need(exporter, 32, "the MLS exporter");
  return kmac("CHAT_MAILBOX", exporter, new W().u64(epoch).done(), 32);
}

/** What the relay files a mailbox under and stores: SHA-256 of the secret, so its database cannot read or write the mailbox. */
export function chatMailboxId(boxSecret: Uint8Array): Uint8Array {
  need(boxSecret, 32, "the mailbox secret");
  return sha256(boxSecret);
}

/** A device's welcome inbox: SHA-256 of its chat signing key. */
export function chatInboxId(deviceSigningKey: Uint8Array): Uint8Array {
  if (deviceSigningKey.length === 0) throw bad("a device has a signing key");
  return sha256(deviceSigningKey);
}
