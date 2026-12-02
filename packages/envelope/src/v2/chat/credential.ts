// The chat's authentication service is the client itself (PLAN-CHAT §3.4): before a device is added, shown as a member or
// believed as an author, its credential is judged here against the chain's facts. The account's registered ML-DSA-87 key
// signed the card and the device list; the card lets this device chat and is current, not revoked by the account's watermark,
// and on the newest device list seen; and the MLS leaf's signing key is exactly the card's. Anything unreadable is a refusal.
import { sha256 } from "@noble/hashes/sha2.js";
import { equalCt } from "../bytes.js";
import {
  CAPS,
  type DeviceCard,
  type DeviceList,
  decodeDeviceCard,
  decodeDeviceList,
  deviceCardHash,
  deviceCardValidAt,
  deviceListCovers,
  verifyDeviceCardSignature,
  verifyDeviceListSignature,
} from "../keys/device.js";

/** What an MLS leaf presents. The identity is the account and the device id; the rest proves it. */
export interface ChatCredential {
  account: string;
  deviceId: Uint8Array;
  /** the device card bytes */
  card: Uint8Array;
  /** the account's signed device list bytes */
  list: Uint8Array;
  /** the MLS leaf's signature public key */
  leafSignatureKey: Uint8Array;
}

export interface ChatFacts {
  /** the account's ML-DSA-87 key as registered on chain now (rotation is judged by the caller) */
  accountKey: Uint8Array;
  /** `LiroKeyStatus.cardsNotBefore` of the account; null when it could not be read */
  cardsNotBefore: bigint | null;
  /**
   * The highest device-list sequence number this client has ever seen for the account, from ANY list the account validly
   * signed, including one that refused a device; null the first time. `noteChatList` keeps it.
   */
  highestListSeq: bigint | null;
  /** the SHA-256 of the list seen at that number, when kept: another list with the same number is refused */
  highestListHash?: Uint8Array | null;
  /** Unix seconds */
  now: bigint;
  /** the chat was created with the labelled compatibility option (classical Ed25519 device keys) */
  allowCompat: boolean;
}

export type ChatSuite = "pq" | "compat";
export type ChatRefusal =
  | "malformed"
  | "wrong_account"
  | "wrong_device"
  | "card_signature"
  | "no_chat_capability"
  | "compat_not_allowed"
  | "card_not_current"
  | "watermark_unknown"
  | "revoked"
  | "list_signature"
  | "list_stale"
  | "list_conflict"
  | "list_expired"
  | "not_listed"
  | "leaf_key_mismatch";

/** A device list whose signature verified under the account's key: remember it, whatever the verdict. */
export interface SeenList {
  seq: bigint;
  /** SHA-256 of the list bytes */
  hash: Uint8Array;
}

export type ChatVerdict =
  | {
      ok: true;
      suite: ChatSuite;
      card: DeviceCard;
      list: DeviceList;
      listSeq: bigint;
      listHash: Uint8Array;
    }
  | { ok: false; reason: ChatRefusal; listSeq?: bigint; listHash?: Uint8Array };

/**
 * What the client keeps per account after EVERY verdict, pass or refusal: the newest validly signed list. The list that removes
 * a device refuses it, and that refusal is exactly what must raise the number, or an older list would let the device back.
 */
export function noteChatList(prev: SeenList | null, v: ChatVerdict): SeenList | null {
  if (v.listSeq === undefined || v.listHash === undefined) return prev;
  if (prev && prev.seq >= v.listSeq) return prev;
  return { seq: v.listSeq, hash: v.listHash };
}

export function checkChatCredential(c: ChatCredential, f: ChatFacts): ChatVerdict {
  // the list is judged first and on its own: every verdict reached after its signature verified reports it
  let list: DeviceList | null = null;
  let seen: { listSeq: bigint; listHash: Uint8Array } | null = null;
  let listProblem: ChatRefusal = "malformed";
  try {
    const l = decodeDeviceList(c.list);
    if (l.account !== c.account) listProblem = "wrong_account";
    else if (!verifyDeviceListSignature(f.accountKey, l)) listProblem = "list_signature";
    else {
      list = l;
      seen = { listSeq: l.seq, listHash: sha256(c.list) };
    }
  } catch {
    list = null;
  }
  const no = (reason: ChatRefusal): ChatVerdict => ({ ok: false, reason, ...(seen ?? {}) });
  let card: DeviceCard;
  try {
    card = decodeDeviceCard(c.card);
  } catch {
    return no("malformed");
  }
  if (card.account !== c.account) return no("wrong_account");
  if (!equalCt(card.deviceId, c.deviceId)) return no("wrong_device");
  if (!verifyDeviceCardSignature(f.accountKey, card)) return no("card_signature");
  if ((card.caps & CAPS.chat) === 0) return no("no_chat_capability");
  const suite: ChatSuite | null = card.sigAlg === 2 ? "pq" : card.sigAlg === 1 ? "compat" : null;
  if (!suite) return no("no_chat_capability");
  if (suite === "compat" && !f.allowCompat) return no("compat_not_allowed");
  if (!deviceCardValidAt(card, f.now)) return no("card_not_current");
  if (f.cardsNotBefore === null) return no("watermark_unknown");
  if (card.issuedAt < f.cardsNotBefore) return no("revoked");
  if (!list || !seen) return no(listProblem);
  if (f.highestListSeq !== null && list.seq < f.highestListSeq) return no("list_stale");
  if (
    f.highestListHash &&
    list.seq === f.highestListSeq &&
    !equalCt(seen.listHash, f.highestListHash)
  )
    return no("list_conflict");
  if (list.validUntil < f.now) return no("list_expired");
  if (!deviceListCovers(list, f.now, deviceCardHash(c.card))) return no("not_listed");
  if (!equalCt(card.mlsSigKey, c.leafSignatureKey)) return no("leaf_key_mismatch");
  return { ok: true, suite, card, list, ...seen };
}
