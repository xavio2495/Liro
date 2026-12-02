// Recipient card v2 (SPEC-KEYS §6): "this account's seal keys are these", signed by the ACCOUNT's ML-DSA key and wrapping
// the QoreSeal v1 card TEXT (the exact text the account signs; the SDK's own signatures are not carried, the ML-DSA
// signature over this card replaces them). The roster of a document stores these bytes; a member checks each one against
// the chain at the anchor time, not today.
import { sha3_256 } from "@noble/hashes/sha3.js";
import { mldsa87 } from "@qorechain/pqc";
import { type RecipientCardFields, recipientCardText } from "@qorechain/qoreseal";
import { domain } from "../../domains.js";
import { concat, equalCt, fromHex, toHex } from "../bytes.js";
import { R, W } from "../codec.js";
import { V2Error } from "../errors.js";
import { hashPure } from "../hash.js";
import { MLDSA87_SIG } from "./device.js";

const bad = (m: string) => new V2Error("CARD_INVALID", m);
const prefix = () => new W().str(domain("CARD")).done();
const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });

export const MAX_CARD2_LIFETIME = 30n * 86_400n;
/** Clock skew allowed between a card's `issuedAt` and the moment it is judged. */
export const CARD_SKEW = 300n;

export interface CardV2 {
  account: string;
  chainId: string;
  evmChainId: number;
  /** The SDK's v1 card text exactly as `recipientCardText` produces it. */
  cardText: string;
  /** SHA3-256 of the registered ML-KEM-1024 key (what the v1 card's `mlkemKeySha3` says). */
  kemKeyId: Uint8Array;
  /** Height at which that KEM key was registered; a fresh rotation changes it. */
  kemRegisteredHeight: bigint;
  issuedAt: bigint;
  expiresAt: bigint;
  seq: bigint;
  displayName: string;
  signature: Uint8Array;
}

function validName(n: string): boolean {
  if (n !== n.normalize("NFC") || [...n].length > 64 || n !== n.trim()) return false;
  return !/[\p{Cc}\p{Cf}\p{Cs}]/u.test(n);
}

/** Reads the v1 card text back into fields; only the SDK's own canonical text is accepted. */
export function parseCardText(text: string): RecipientCardFields {
  const lines = text.split("\n");
  const take = (i: number, label: string): string => {
    const l = lines[i] ?? "";
    if (!l.startsWith(label)) throw bad("the embedded card text is not a QoreSeal v1 card");
    return l.slice(label.length);
  };
  if (lines.length !== 6 || lines[0] !== "QoreSeal recipient card v1")
    throw bad("the embedded card text is not a QoreSeal v1 card");
  const fields: RecipientCardFields = {
    chainId: take(1, "Chain ID: "),
    address: take(2, "Address: "),
    mlkemKeySha3: take(3, "ML-KEM-1024 key SHA3-256: "),
    x25519PublicKey: take(4, "X25519 key: "),
    issuedAt: take(5, "Issued at: "),
  };
  let again: string;
  try {
    again = recipientCardText(fields);
  } catch {
    throw bad("the embedded card text is not valid");
  }
  if (again !== text) throw bad("the embedded card text is not canonical");
  return fields;
}

export function validateCardV2(c: Omit<CardV2, "signature">): void {
  if (c.kemKeyId.length !== 32) throw bad("the KEM key id is 32 bytes");
  const f = parseCardText(c.cardText);
  if (f.address !== c.account || f.chainId !== c.chainId)
    throw bad("the embedded card is for another account or chain");
  if (f.mlkemKeySha3 !== toHex(c.kemKeyId))
    throw bad("the KEM key id does not match the embedded card");
  if (c.expiresAt <= c.issuedAt) throw bad("the card expires before it is issued");
  if (c.expiresAt - c.issuedAt > MAX_CARD2_LIFETIME) throw bad("a card lasts at most 30 days");
  if (!Number.isSafeInteger(c.evmChainId) || c.evmChainId < 0) throw bad("bad EVM chain id");
  if (!validName(c.displayName)) throw bad("the display name is not allowed");
}

const body = (c: Omit<CardV2, "signature">): Uint8Array =>
  new W()
    .str(domain("TAG_CARD2"))
    .str(c.account)
    .str(c.chainId)
    .u64(BigInt(c.evmChainId))
    .bytes(te.encode(c.cardText))
    .fixed(c.kemKeyId, 32, "kemKeyId")
    .u64(c.kemRegisteredHeight)
    .u64(c.issuedAt)
    .u64(c.expiresAt)
    .u64(c.seq)
    .str(c.displayName)
    .done();

export function encodeCardV2(c: CardV2): Uint8Array {
  validateCardV2(c);
  return new W().bytes(body(c)).bytes(c.signature).done();
}

export function signCardV2(accountSecretKey: Uint8Array, c: Omit<CardV2, "signature">): CardV2 {
  validateCardV2(c);
  return {
    ...c,
    signature: mldsa87.sign(accountSecretKey, concat(prefix(), body(c)), { hedged: true }),
  };
}

export function decodeCardV2(bytes: Uint8Array): CardV2 {
  const r = new R(bytes);
  const bodyBytes = r.bytes(16 * 1024);
  const signature = r.bytes(MLDSA87_SIG);
  r.end();
  const b = new R(bodyBytes);
  if (b.str(64) !== domain("TAG_CARD2")) throw bad("not a card v2");
  const account = b.str(64);
  const chainId = b.str(64);
  const evm = b.u64();
  if (evm > BigInt(Number.MAX_SAFE_INTEGER)) throw bad("bad EVM chain id");
  let cardText: string;
  try {
    cardText = td.decode(b.bytes(8 * 1024));
  } catch {
    throw bad("the embedded card is not valid text");
  }
  const c: CardV2 = {
    account,
    chainId,
    evmChainId: Number(evm),
    cardText,
    kemKeyId: b.fixed(32),
    kemRegisteredHeight: b.u64(),
    issuedAt: b.u64(),
    expiresAt: b.u64(),
    seq: b.u64(),
    displayName: b.str(512),
    signature,
  };
  b.end();
  validateCardV2(c);
  if (!equalCt(encodeCardV2(c), bytes))
    throw new V2Error("NON_CANONICAL", "the card is not in its canonical form");
  return c;
}

/** `cardHash = H("liro/v2/card-hash", card)`: what a member commitment binds. */
export const cardV2Hash = (cardBytes: Uint8Array): Uint8Array => hashPure("CARD_HASH", cardBytes);

export function verifyCardV2Signature(accountPublicKey: Uint8Array, c: CardV2): boolean {
  try {
    return mldsa87.verify(accountPublicKey, concat(prefix(), body(c)), c.signature);
  } catch {
    return false;
  }
}

export interface CardChainFacts {
  /** The account's ML-DSA key(s) a signature may verify under (the current one, plus earlier ones named by certificates). */
  accountKeys: readonly Uint8Array[];
  /** The ML-KEM-1024 key registered for the account on chain, and the height it was registered at. */
  kem: { publicKey: Uint8Array; registeredHeight: bigint };
  /** The document's anchor time: cards are judged then, not today. */
  anchoredAt: bigint;
  /** `LiroKeyStatus.cardsNotBefore` (current value), when the caller could read it. */
  watermark?: bigint | null;
}

export type CardJudgement =
  | { ok: true; notes: string[]; kemPublicKey: Uint8Array; x25519PublicKey: Uint8Array }
  | { ok: false; reason: string; unverifiable?: boolean };

/**
 * Steps 1 to 5 of SPEC-KEYS §6 at the anchor time. The account signature must verify under one of `accountKeys`; the embedded
 * v1 card text carries the keys the chain registers; the KEM key must be the registered one. A KEM key registered LATER than the
 * card says means the member rotated afterwards: the card cannot be checked against the chain any more (`unverifiable`, shown
 * as "not checked", never as a forgery). A signature that does not verify under the account's CURRENT key is likewise "not
 * checked": a member can rotate their key at will and must not turn everyone else's verdict red, and without that member's
 * rotation chain a forgery cannot be told from a rotation (the leaf binding below still holds). One registered EARLIER, or a different key at the same height, is a failure.
 */
export function judgeCardV2(c: CardV2, f: CardChainFacts): CardJudgement {
  if (!f.accountKeys.some((k) => verifyCardV2Signature(k, c)))
    return {
      ok: false,
      unverifiable: true,
      reason:
        "this member's signing key was replaced after the card was issued, or the card is not theirs",
    };
  if (c.kemRegisteredHeight > f.kem.registeredHeight)
    return { ok: false, reason: "the card claims a newer key registration than the chain has" };
  if (c.kemRegisteredHeight < f.kem.registeredHeight)
    return {
      ok: false,
      unverifiable: true,
      reason: "this member's encryption key was replaced after the card was issued",
    };
  if (!equalCt(sha3_256(f.kem.publicKey), c.kemKeyId))
    return { ok: false, reason: "the card's key is not the key registered on chain" };
  if (c.issuedAt > f.anchoredAt + CARD_SKEW)
    return { ok: false, reason: "the card was issued after the document was recorded" };
  if (f.anchoredAt > c.expiresAt)
    return { ok: false, reason: "the card had expired when the document was recorded" };
  if (f.watermark != null && c.issuedAt < f.watermark && f.anchoredAt >= f.watermark - CARD_SKEW)
    return {
      ok: false,
      reason: "the card was revoked (issued before the account's card watermark)",
    };
  const x25519 = fromHex(parseCardText(c.cardText).x25519PublicKey);
  if (x25519.length !== 32) return { ok: false, reason: "the card's X25519 key is not 32 bytes" };
  const notes = f.watermark == null ? ["the card watermark could not be read"] : [];
  return {
    ok: true,
    notes,
    kemPublicKey: f.kem.publicKey,
    x25519PublicKey: x25519,
  };
}
