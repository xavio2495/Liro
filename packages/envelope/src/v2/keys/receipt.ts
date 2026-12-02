// Access receipts (SPEC-ENVELOPE-V2 §7.5, SPEC-KEYS §7): a device signs "this device fetched or opened this content" with its
// receipt key; a batcher collects them, checks every one, and anchors the root of a tree over them with `anchorReceipts`. This
// file is the whole format: the body and signed bytes, the leaf, the tree (root, audit path, check), the batch builder, the
// inclusion proof a verifier checks against the anchored root, and the checks a batcher MUST make before a receipt may enter a
// batch. Pure of everything but ML-DSA and keccak, so a page can check a proof.
import { keccak_256 } from "@noble/hashes/sha3.js";
import { mldsa87 } from "@qorechain/pqc";
import { domain } from "../../domains.js";
import { concat, equalCt, toHex, u8, u32 } from "../bytes.js";
import { R, W } from "../codec.js";
import { V2Error } from "../errors.js";
import { compareLeaves, treeNode } from "../tree.js";
import {
  CAPS,
  type DeviceCard,
  type DeviceList,
  decodeDeviceCard,
  deviceCardHash,
  deviceCardValidAt,
  deviceListCovers,
  MLDSA87_PK,
  MLDSA87_SIG,
  verifyDeviceCardSignature,
  verifyDeviceListSignature,
} from "./device.js";

/** What the device did: 1 = fetched the blob through a gateway, 2 = opened the document (the signer unwrapped its key). */
export const RECEIPT_KIND = { fetch: 1, open: 2 } as const;

/** Receipts one request to the batcher may carry. */
export const MAX_REQUEST_RECEIPTS = 256;
/** Receipts one anchored root may cover: bounds a proof to 16 hashes. */
export const MAX_BATCH_RECEIPTS = 65_536;
/** A receipt older than this at submission is refused (a batcher may be stricter): devices may hold receipts while offline. */
export const MAX_RECEIPT_AGE_SECONDS = 7n * 86_400n;
/**
 * How long a receipt may wait between a batcher accepting it and the anchor landing (the batching interval plus margin). A page
 * judges at the anchor's time, so it allows this much extra on the two time rules the batcher applied at submission.
 */
export const MAX_BATCH_DELAY_SECONDS = 86_400n;
/** A receipt dated further ahead than this is refused: the same bound the contract puts on `toTs`. */
export const MAX_RECEIPT_FUTURE_SECONDS = 300n;

export interface ReceiptBody {
  roomId: Uint8Array;
  docId: Uint8Array;
  contentId: Uint8Array;
  kind: 1 | 2;
  /** Unix seconds, the device's own clock: a claim, judged against the batcher's clock and the card's validity. */
  ts: bigint;
  deviceCardHash: Uint8Array;
}
export interface Receipt extends ReceiptBody {
  signature: Uint8Array;
}

const bad = (m: string) => new V2Error("MALFORMED", m);
const prefix = () => new W().str(domain("RECEIPT")).done();

export function validateReceiptBody(b: ReceiptBody): void {
  if (b.roomId.length !== 32 || b.docId.length !== 32 || b.deviceCardHash.length !== 32)
    throw bad("roomId, docId and deviceCardHash are 32 bytes");
  if (b.contentId.length !== 16) throw bad("contentId is 16 bytes");
  if (b.kind !== RECEIPT_KIND.fetch && b.kind !== RECEIPT_KIND.open)
    throw bad("unknown receipt kind");
  if (b.ts < 0n || b.ts > 0xffff_ffff_ffff_ffffn) throw bad("ts is out of range");
}

export function encodeReceiptBody(b: ReceiptBody): Uint8Array {
  validateReceiptBody(b);
  return new W()
    .str(domain("TAG_RECEIPT"))
    .fixed(b.roomId, 32, "roomId")
    .fixed(b.docId, 32, "docId")
    .fixed(b.contentId, 16, "contentId")
    .u8(b.kind)
    .u64(b.ts)
    .fixed(b.deviceCardHash, 32, "deviceCardHash")
    .done();
}

/** Signs with the device's receipt key (ML-DSA-87), domain `liro/v2/receipt`. */
export function signReceipt(receiptSecretKey: Uint8Array, body: ReceiptBody): Receipt {
  const bytes = encodeReceiptBody(body);
  return {
    ...body,
    signature: mldsa87.sign(receiptSecretKey, concat(prefix(), bytes), { hedged: true }),
  };
}

/** The signed receipt: what is stored, batched and hashed into a leaf. */
export function encodeReceipt(r: Receipt): Uint8Array {
  if (r.signature.length !== MLDSA87_SIG) throw bad("a receipt signature is 4627 bytes");
  return new W().bytes(encodeReceiptBody(r)).bytes(r.signature).done();
}

export function decodeReceipt(bytes: Uint8Array): Receipt {
  const r = new R(bytes);
  const bodyBytes = r.bytes(1024);
  const signature = r.bytes(MLDSA87_SIG);
  r.end();
  const b = new R(bodyBytes);
  if (b.str(64) !== domain("TAG_RECEIPT")) throw bad("not a receipt");
  const out: Receipt = {
    roomId: b.fixed(32),
    docId: b.fixed(32),
    contentId: b.fixed(16),
    kind: b.u8() as 1 | 2,
    ts: b.u64(),
    deviceCardHash: b.fixed(32),
    signature,
  };
  b.end();
  validateReceiptBody(out);
  if (!equalCt(encodeReceipt(out), bytes))
    throw new V2Error("NON_CANONICAL", "the receipt is not in its canonical form");
  return out;
}

export function verifyReceiptSignature(receiptKey: Uint8Array, r: Receipt): boolean {
  try {
    if (receiptKey.length !== MLDSA87_PK) return false;
    return mldsa87.verify(receiptKey, concat(prefix(), encodeReceiptBody(r)), r.signature);
  } catch {
    return false;
  }
}

// ---- the tree -------------------------------------------------------------------------------------------------------
// keccak256 like the member tree, with the same node (0x01 ‖ left ‖ right) and the same ascending order of leaves, but the
// RFC 9162 shape (split at the largest power of two below n) instead of padding to a perfect tree: a receipt log has no
// reason to carry dummy leaves, and the leaf count is anchored next to the root, so a proof is checked by (index, count).

/** keccak256(0x00 ‖ "liro/v2/receipt-leaf" ‖ signed receipt bytes): the signature is inside, so a proof shows it existed. */
export const receiptLeaf = (signedBytes: Uint8Array): Uint8Array =>
  keccak_256(concat(u8(0), new TextEncoder().encode(domain("RECEIPT_LEAF")), signedBytes));

const split = (n: number): number => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};

const innerRoot = (leaves: readonly Uint8Array[], lo = 0, hi = leaves.length): Uint8Array => {
  if (hi - lo === 1) return leaves[lo] as Uint8Array;
  const k = split(hi - lo);
  return treeNode(innerRoot(leaves, lo, lo + k), innerRoot(leaves, lo + k, hi));
};

/** keccak256(u32(count) ‖ treeRoot): what `anchorReceipts` records as `root`, so the count it records next to it is bound to it. */
const commit = (count: number, treeRoot: Uint8Array): Uint8Array =>
  keccak_256(concat(u32(count), treeRoot));

/** The tree root over leaves that are already sorted ascending and distinct (what a proof's path leads to). */
export function receiptTreeRoot(leaves: readonly Uint8Array[]): Uint8Array {
  if (leaves.length < 1 || leaves.length > MAX_BATCH_RECEIPTS)
    throw new RangeError("a batch holds 1 to 65,536 receipts");
  return innerRoot(leaves);
}

/** The anchored root: the tree root with the leaf count committed into it. */
export const receiptRoot = (leaves: readonly Uint8Array[]): Uint8Array =>
  commit(leaves.length, receiptTreeRoot(leaves));

/** Sibling hashes from the leaf up (RFC 9162 audit path): the sides follow from the index and the count. */
export function receiptPath(leaves: readonly Uint8Array[], index: number): Uint8Array[] {
  const n = leaves.length;
  if (!Number.isInteger(index) || index < 0 || index >= n)
    throw new RangeError("leaf index out of range");
  const go = (lo: number, hi: number, i: number): Uint8Array[] => {
    if (hi - lo === 1) return [];
    const k = split(hi - lo);
    return i < k
      ? [...go(lo, lo + k, i), innerRoot(leaves, lo + k, hi)]
      : [...go(lo + k, hi, i - k), innerRoot(leaves, lo, lo + k)];
  };
  return go(0, n, index);
}

/** How many hashes the path of leaf `index` in a tree of `count` leaves has (RFC 9162 §2.1.3.2 walked without hashing). */
export function pathLength(index: number, count: number): number {
  let fn = index;
  let sn = count - 1;
  let n = 0;
  while (sn !== 0) {
    if ((fn & 1) === 1 || fn === sn) {
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    }
    fn >>= 1;
    sn >>= 1;
    n++;
  }
  return n;
}

/** RFC 9162 §2.1.3.2: the path must be exactly as long as the position needs, and lead, with `count` committed, to `root`. */
export function verifyReceiptPath(
  leaf: Uint8Array,
  index: number,
  count: number,
  path: readonly Uint8Array[],
  root: Uint8Array,
): boolean {
  if (!Number.isInteger(index) || !Number.isInteger(count)) return false;
  if (count < 1 || count > MAX_BATCH_RECEIPTS || index < 0 || index >= count) return false;
  if (path.length !== pathLength(index, count)) return false;
  let fn = index;
  let sn = count - 1;
  let r = leaf;
  for (const p of path) {
    if (p.length !== 32) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = treeNode(p, r);
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      r = treeNode(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && equalCt(commit(count, r), root);
}

// ---- a batch --------------------------------------------------------------------------------------------------------

export interface ReceiptBatch {
  roomId: Uint8Array;
  /** The arguments of `anchorReceipts(roomId, root, count, fromTs, toTs)`. */
  root: Uint8Array;
  count: number;
  fromTs: bigint;
  toTs: bigint;
  /** In tree order (ascending leaf hash): `entries[i]` is leaf `i`. */
  entries: Array<{ signed: Uint8Array; leaf: Uint8Array; receipt: Receipt }>;
}

/**
 * Builds the batch for ONE room from signed receipts that the caller has ALREADY verified (`verifyReceipt`): this only
 * orders and hashes them. Refused: none or more than 65,536, receipts for different rooms, two receipts with the same body
 * (a device signs one event once; ML-DSA is hedged, so the same body can carry two different signatures and would count twice).
 */
export function buildReceiptBatch(signedReceipts: readonly Uint8Array[]): ReceiptBatch {
  if (signedReceipts.length < 1) throw bad("a batch needs at least one receipt");
  if (signedReceipts.length > MAX_BATCH_RECEIPTS)
    throw new V2Error("TOO_LARGE", "a batch holds at most 65,536 receipts");
  const entries = signedReceipts.map((signed) => {
    const receipt = decodeReceipt(signed);
    return { signed, leaf: receiptLeaf(signed), receipt };
  });
  const room = (entries[0] as { receipt: Receipt }).receipt.roomId;
  const bodies = new Set<string>();
  let fromTs = (entries[0] as { receipt: Receipt }).receipt.ts;
  let toTs = fromTs;
  for (const e of entries) {
    if (!equalCt(e.receipt.roomId, room)) throw bad("a batch is for one room");
    const key = toHex(encodeReceiptBody(e.receipt));
    if (bodies.has(key)) throw bad("the same receipt is in the batch twice");
    bodies.add(key);
    if (e.receipt.ts < fromTs) fromTs = e.receipt.ts;
    if (e.receipt.ts > toTs) toTs = e.receipt.ts;
  }
  entries.sort((a, b) => compareLeaves(a.leaf, b.leaf));
  return {
    roomId: room,
    root: receiptRoot(entries.map((e) => e.leaf)),
    count: entries.length,
    fromTs,
    toTs,
    entries,
  };
}

// ---- the inclusion proof --------------------------------------------------------------------------------------------

export interface Inclusion {
  signed: Uint8Array;
  index: number;
  count: number;
  path: Uint8Array[];
}

export function inclusionProof(batch: ReceiptBatch, index: number): Inclusion {
  const e = batch.entries[index];
  if (!e) throw new RangeError("receipt index out of range");
  return {
    signed: e.signed,
    index,
    count: batch.count,
    path: receiptPath(
      batch.entries.map((x) => x.leaf),
      index,
    ),
  };
}

/** `LIRO-RECEIPTPROOF/1 ‖ bytes(signed receipt) ‖ u32 index ‖ u32 count ‖ u8 depth ‖ depth × 32 bytes`. */
export function encodeInclusion(p: Inclusion): Uint8Array {
  if (p.path.length !== pathLength(p.index, p.count)) throw bad("the path is not the right length");
  const w = new W()
    .str(domain("TAG_RECEIPT_PROOF"))
    .bytes(p.signed)
    .u32(p.index)
    .u32(p.count)
    .u8(p.path.length);
  for (const h of p.path) w.fixed(h, 32, "path");
  return w.done();
}

export function decodeInclusion(bytes: Uint8Array): Inclusion {
  const r = new R(bytes);
  if (r.str(64) !== domain("TAG_RECEIPT_PROOF")) throw bad("not a receipt proof");
  const signed = r.bytes(8 * 1024);
  const index = r.u32();
  const count = r.u32();
  if (count < 1 || count > MAX_BATCH_RECEIPTS || index >= count)
    throw bad("index or count is out of range");
  const depth = r.u8();
  if (depth !== pathLength(index, count)) throw bad("the path is not the right length");
  const path: Uint8Array[] = [];
  for (let i = 0; i < depth; i++) path.push(r.fixed(32));
  r.end();
  const out = { signed, index, count, path };
  if (!equalCt(encodeInclusion(out), bytes))
    throw new V2Error("NON_CANONICAL", "the receipt proof is not in its canonical form");
  return out;
}

/** What `ReceiptsAnchored(roomId, root, count, from, to)` and the anchor's block say. */
export interface AnchoredReceipts {
  roomId: Uint8Array;
  root: Uint8Array;
  count: number;
  fromTs: bigint;
  toTs: bigint;
}

export type InclusionResult = { ok: true; receipt: Receipt } | { ok: false; reason: string };

/**
 * Checks a proof against what the chain recorded: the receipt decodes canonically, belongs to that room, is dated inside the
 * window, and its leaf reaches the anchored root at the claimed index among exactly the anchored count.
 *
 * THIS IS NOT A VERDICT ON THE RECEIPT. It does not check the signature or the card, and the roles that may call
 * `anchorReceipts` (grantor, uploader, relayer) can anchor a root over receipts with random signatures. A page must not say
 * "this device opened it" on this result alone: use `verifyAnchoredReceipt`.
 */
export function verifyInclusion(proofBytes: Uint8Array, anchor: AnchoredReceipts): InclusionResult {
  let p: Inclusion;
  let receipt: Receipt;
  try {
    p = decodeInclusion(proofBytes);
    receipt = decodeReceipt(p.signed);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (p.count !== anchor.count) return { ok: false, reason: "count_mismatch" };
  if (!equalCt(receipt.roomId, anchor.roomId)) return { ok: false, reason: "wrong_room" };
  if (receipt.ts < anchor.fromTs || receipt.ts > anchor.toTs)
    return { ok: false, reason: "outside_window" };
  if (!verifyReceiptPath(receiptLeaf(p.signed), p.index, p.count, p.path, anchor.root))
    return { ok: false, reason: "not_in_root" };
  return { ok: true, receipt };
}

// ---- what a batcher checks before a receipt may enter a batch -------------------------------------------------------------

export type ReceiptRefusal =
  | "malformed"
  | "too_old"
  | "in_the_future"
  | "card_mismatch"
  | "card_invalid"
  | "no_receipts_capability"
  | "card_signature"
  | "card_not_valid_at_ts"
  | "list_required"
  | "list_invalid"
  | "list_expired"
  | "not_listed"
  | "signature_invalid";

export type ReceiptVerdict =
  | { ok: true; receipt: Receipt; card: DeviceCard }
  | { ok: false; reason: ReceiptRefusal };

export interface VerifyReceiptInput {
  /** The signed receipt bytes. */
  receipt: Uint8Array;
  /** The device card bytes the receipt names by hash. */
  card: Uint8Array;
  /** The account's ML-DSA public key as it stood at the receipt's time (the caller judges rotation: `judgeKeyPeriod`). */
  accountPublicKey: Uint8Array;
  /** The batcher's clock, Unix seconds. */
  now: bigint;
  /** The key the device LIST was signed with, when it differs from `accountPublicKey` (after a rotation the card and the list can be signed by different keys of the account). Default: `accountPublicKey`. */
  listPublicKey?: Uint8Array;
  /** The account's device list; its signature and coverage of the card at `ts` are checked. */
  list?: DeviceList;
  /** Default true: a batcher must not skip the device list. */
  requireList?: boolean;
  maxAgeSeconds?: bigint;
  maxFutureSeconds?: bigint;
  /** Extra seconds a list may have run out before `now` and still count (0 for a batcher; the page's combined check allows a batch delay). */
  listSlackSeconds?: bigint;
}

/**
 * The checks a batcher MUST make on every receipt before batching it (product-head, 2026-12-02): the receipt is canonical and
 * recent; the card it names is canonical, signed by the account key, has the receipts capability, covers the receipt's time and
 * is in a device list that the account signed and that covers that time; and the receipt's signature verifies under the card's
 * receipt key. The cheap checks come first. What it cannot check is on the chain and is the caller's: that the document
 * (`receipt.roomId`, `receipt.docId`) is anchored, and that the account key is the right one for that time.
 */
export function verifyReceipt(i: VerifyReceiptInput): ReceiptVerdict {
  let receipt: Receipt;
  try {
    receipt = decodeReceipt(i.receipt);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  const maxAge = i.maxAgeSeconds ?? MAX_RECEIPT_AGE_SECONDS;
  const maxAhead = i.maxFutureSeconds ?? MAX_RECEIPT_FUTURE_SECONDS;
  if (receipt.ts + maxAge < i.now) return { ok: false, reason: "too_old" };
  if (receipt.ts > i.now + maxAhead) return { ok: false, reason: "in_the_future" };
  if (!equalCt(deviceCardHash(i.card), receipt.deviceCardHash))
    return { ok: false, reason: "card_mismatch" };
  let card: DeviceCard;
  try {
    card = decodeDeviceCard(i.card);
  } catch {
    return { ok: false, reason: "card_invalid" };
  }
  if ((card.caps & CAPS.receipts) === 0) return { ok: false, reason: "no_receipts_capability" };
  if (!deviceCardValidAt(card, receipt.ts)) return { ok: false, reason: "card_not_valid_at_ts" };
  if (i.list === undefined) {
    if (i.requireList !== false) return { ok: false, reason: "list_required" };
  } else {
    if (
      i.list.account !== card.account ||
      !verifyDeviceListSignature(i.listPublicKey ?? i.accountPublicKey, i.list)
    )
      return { ok: false, reason: "list_invalid" };
    if (!deviceListCovers(i.list, receipt.ts, receipt.deviceCardHash))
      return { ok: false, reason: "not_listed" };
    // a list that has itself run out at the batcher's clock does not vouch for a device: otherwise a removed or stolen
    // device could hand over the last list that still named it and back-date receipts into that list's lifetime
    if (i.list.validUntil + (i.listSlackSeconds ?? 0n) < i.now)
      return { ok: false, reason: "list_expired" };
  }
  if (!verifyDeviceCardSignature(i.accountPublicKey, card))
    return { ok: false, reason: "card_signature" };
  if (!verifyReceiptSignature(card.receiptKey, receipt))
    return { ok: false, reason: "signature_invalid" };
  return { ok: true, receipt, card };
}

export type AnchoredVerdict =
  | { ok: true; receipt: Receipt; card: DeviceCard }
  | { ok: false; reason: string };

/**
 * The only result a page should show as "this device fetched or opened this": the proof reaches the anchored root AND the
 * receipt passes every check the batcher owed it, judged at the time of the anchor (`anchoredAt`, the anchoring block's
 * time), not at the reader's clock. A receipt is still the signing device's own claim: the anchor does not show that its
 * account was a member of the room (SPEC-ENVELOPE-V2 §7.5).
 */
export function verifyAnchoredReceipt(i: {
  proof: Uint8Array;
  anchor: AnchoredReceipts;
  /** The anchoring block's time, Unix seconds. */
  anchoredAt: bigint;
  card: Uint8Array;
  accountPublicKey: Uint8Array;
  /** As in `verifyReceipt`: the key the list was signed with, if not `accountPublicKey`. */
  listPublicKey?: Uint8Array;
  list?: DeviceList;
  requireList?: boolean;
}): AnchoredVerdict {
  const inc = verifyInclusion(i.proof, i.anchor);
  if (!inc.ok) return { ok: false, reason: `inclusion:${inc.reason}` };
  const p = decodeInclusion(i.proof);
  const v = verifyReceipt({
    receipt: p.signed,
    card: i.card,
    accountPublicKey: i.accountPublicKey,
    now: i.anchoredAt,
    // the batcher judged at submission, up to a batch delay before the anchor: do not call a receipt that passed then invalid now
    maxAgeSeconds: MAX_RECEIPT_AGE_SECONDS + MAX_BATCH_DELAY_SECONDS,
    listSlackSeconds: MAX_BATCH_DELAY_SECONDS,
    ...(i.listPublicKey ? { listPublicKey: i.listPublicKey } : {}),
    ...(i.list ? { list: i.list } : {}),
    ...(i.requireList !== undefined ? { requireList: i.requireList } : {}),
  });
  return v.ok ? v : { ok: false, reason: `receipt:${v.reason}` };
}
