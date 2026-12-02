// The chat's authentication service is the client itself (PLAN-CHAT §3.4): before a device is added, shown as a member or
// believed as an author, its credential is judged here against the chain's facts. The account's registered ML-DSA-87 key
// signed the card and the device list; the card lets this device chat and is current, not revoked by the account's watermark,
// and on the newest device list seen; and the MLS leaf's signing key is exactly the card's. Anything unreadable is a refusal.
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
  /** the highest device-list sequence number this client has ever seen for the account; null the first time */
  highestListSeq: bigint | null;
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
  | "list_expired"
  | "not_listed"
  | "leaf_key_mismatch";

export type ChatVerdict =
  | { ok: true; suite: ChatSuite; card: DeviceCard; list: DeviceList; listSeq: bigint }
  | { ok: false; reason: ChatRefusal };

export function checkChatCredential(c: ChatCredential, f: ChatFacts): ChatVerdict {
  const no = (reason: ChatRefusal): ChatVerdict => ({ ok: false, reason });
  let card: DeviceCard;
  let list: DeviceList;
  try {
    card = decodeDeviceCard(c.card);
    list = decodeDeviceList(c.list);
  } catch {
    return no("malformed");
  }
  if (card.account !== c.account || list.account !== c.account) return no("wrong_account");
  if (!equalCt(card.deviceId, c.deviceId)) return no("wrong_device");
  if (!verifyDeviceCardSignature(f.accountKey, card)) return no("card_signature");
  if ((card.caps & CAPS.chat) === 0) return no("no_chat_capability");
  const suite: ChatSuite | null = card.sigAlg === 2 ? "pq" : card.sigAlg === 1 ? "compat" : null;
  if (!suite) return no("no_chat_capability");
  if (suite === "compat" && !f.allowCompat) return no("compat_not_allowed");
  if (!deviceCardValidAt(card, f.now)) return no("card_not_current");
  if (f.cardsNotBefore === null) return no("watermark_unknown");
  if (card.issuedAt < f.cardsNotBefore) return no("revoked");
  if (!verifyDeviceListSignature(f.accountKey, list)) return no("list_signature");
  if (f.highestListSeq !== null && list.seq < f.highestListSeq) return no("list_stale");
  if (list.validUntil < f.now) return no("list_expired");
  if (!deviceListCovers(list, f.now, deviceCardHash(c.card))) return no("not_listed");
  if (!equalCt(card.mlsSigKey, c.leafSignatureKey)) return no("leaf_key_mismatch");
  return { ok: true, suite, card, list, listSeq: list.seq };
}
