// The receipt batcher (SPEC-SERVICES §4, SPEC-ENVELOPE-V2 §7.5). Devices send signed access receipts ("this device fetched or
// opened this document"); the sponsor checks EVERY one before it may enter a batch, and once an hour anchors the root of a
// tree over a room's receipts with `anchorReceipts`. A receipt is accepted only when:
//   - it is canonical, recent, and for this room and a document the chain holds;
//   - the device card it names is signed by the account's registered ML-DSA key, has the receipts capability and was valid
//     at the receipt's time; the account's device list (also signed by that key) covers the card at that time;
//   - the receipt's own signature verifies under the card's receipt key.
// What this does NOT prove (and the limits text must say): the account key used is the CURRENT registered key, so a card
// signed by a key the account has since rotated away from is refused (the device re-issues its card); and a receipt shows
// "this device reported fetching through Liro at time T", not that it received every byte.
import { randomBytes } from "node:crypto";
import { v2 } from "@liro/envelope";
import { ApiError, type ClientId, type Clock, Windows } from "@liro/service-kit";
import { AnchorSubmitError } from "./anchor.js";
import type { ReceiptsAnchorCall } from "./anchor-tx.js";
import type { AnchorChain } from "./precheck.js";
import { ROLE_RELAYER } from "./precheck.js";
import { type BatchRow, ReceiptStore } from "./receipts-store.js";
import type { RotationTime } from "./rotation-time.js";

export { ReceiptStore };

const ROOM_FLAG_RECEIPTS_REQUIRED = 8;
const ROOM_FLAG_MIGRATED = 1 << 14;
const ROOM_FLAG_PAUSED = 1 << 15;
const HOUR = 3600;
/** A batch the contract refuses is simulated again this often (the simulation catches a revert before any fee is spent). */
const REVERT_RETRY_SECONDS = 600;
const DAY = 86_400;
const MAX_CARDS = 64;
const MAX_CERTS = 16;
const MAX_MANIFESTS = 64;
const MAX_MANIFEST_BYTES = 256 * 1024;
/** Blocks before the head at which the look for a batch's anchor begins. */
const START_MARGIN_BLOCKS = 50;
const REQUEST_FIELDS = new Set(["roomId", "receipts", "cards", "lists", "rotations", "manifests"]);
const MAX_LISTS = 64;
const HEX32 = /^[0-9a-f]{64}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;

export interface ReceiptSettings {
  /** Seconds a receipt waits (counted from its arrival) before its room's batch is anchored. */
  intervalSeconds: number;
  /** Receipts accepted per UTC day, all clients. */
  maxPerDay: number;
  /** Receipts held but not yet anchored; more are refused with 503. */
  maxPending: number;
  /** Requests one client may make per hour (counted before any work), and how many may be refused first. */
  requestsPerHour: number;
  rejectedPerHour: number;
  /** Receipts one account may have accepted per UTC day (all its devices together), and one room (all its members together). */
  perAccountPerDay: number;
  perRoomPerDay: number;
  /** Requests per hour, all clients together (the per-client limit alone can be spread over many addresses). */
  aggregateRequestsPerHour: number;
  /** Receipts one device (card) may have accepted per UTC day: one device can sign the same event many times with other times. */
  perDevicePerDay: number;
  /** Days a receipt is kept after its batch ended (it is needed to serve its inclusion proof). */
  retentionDays: number;
  /** Seconds after a send began before the chain is asked whether it landed (its transaction may still be waiting to be mined). */
  recoveryGraceSeconds: number;
  /** A batch that could not be sent for this long is given up on. */
  maxBatchAgeSeconds: number;
}

export const DEFAULT_RECEIPT_SETTINGS: ReceiptSettings = {
  intervalSeconds: HOUR,
  maxPerDay: 100_000,
  maxPending: 200_000,
  requestsPerHour: 30,
  rejectedPerHour: 300,
  perDevicePerDay: 500,
  perAccountPerDay: 1500,
  perRoomPerDay: 25_000,
  aggregateRequestsPerHour: 600,
  retentionDays: 90,
  recoveryGraceSeconds: 60,
  maxBatchAgeSeconds: 3 * DAY,
};

export interface ReceiptTxPort {
  anchorReceipts(
    c: ReceiptsAnchorCall,
  ): Promise<{ txHash: string; block: number; feeUqor?: number }>;
}

/** The day's fee budget the anchor queue keeps; receipts spend from the same one. */
export interface SpendPort {
  stopped(): boolean;
  record(feeUqor: number | undefined): void;
}

/** What one request has already verified: each distinct card and list is checked once. */
interface JudgeCache {
  /** Per card / per account: which of the account's keys (by a short id) verified its signature. */
  card: Map<string, Map<string, boolean>>;
  list: Map<string, Map<string, boolean>>;
  /** Cards whose first receipt passed the codec's whole check. */
  checked: Set<string>;
}

/** What the batcher needs to ask the chain about its own anchors. */
export interface ReceiptAnchorLookup {
  latestBlock(): Promise<bigint>;
  findReceiptsAnchored(
    roomId: string,
    fromBlock: bigint,
    want: { root: string; count: number; fromTs: bigint; toTs: bigint },
  ): Promise<{ txHash: string; block: number } | null>;
}

export interface ReceiptDeps {
  store: ReceiptStore;
  chain: AnchorChain & {
    /** The manifest hash anchored at an epoch (contract `anchorAt`), or null. */
    getAnchoredHash(roomId: string, docId: string, epoch: number): Promise<string | null>;
  };
  lookup: ReceiptAnchorLookup;
  /**
   * The chain's confirmed time of a key rotation. Without it (or when the chain does not confirm the rotation) a key the
   * account has replaced is not believed at all: the certificate's own dating is a claim, and a receipt is only batched
   * on what the chain confirms.
   */
  rotationTime?: RotationTime;
  tx: ReceiptTxPort;
  spend: SpendPort;
  clock: Clock;
  /** The sponsor's own EVM address: it must hold RELAYER in the room. */
  relayer: string;
  /** The ML-DSA public key registered for a qor1 account, or null. */
  accountKey(account: string): Promise<Uint8Array | null>;
  settings?: Partial<ReceiptSettings>;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export interface SubmitResult {
  accepted: number;
  duplicate: number;
  rejected: { index: number; reason: string }[];
}

const bad = (m: string) => new ApiError("BAD_REQUEST", m);
const unavailable = () => new ApiError("UNAVAILABLE", "the chain cannot be read right now", 30);

/** A key the account has had, with the time its replacement is confirmed (null: the chain does not confirm it). */
export interface PeriodView {
  key: Uint8Array;
  retiredBy: v2.RotationCert | null;
  /** max(the certificate's own date, the block time of the rotation transaction); null when not confirmed. */
  rotatedAt: bigint | null;
}

/**
 * The key an account had that signed something, as of a time. The registered key always counts. A key the account has since
 * replaced counts only when the chain CONFIRMS the replacement (the transaction exists, succeeded, at the claimed height) and
 * both the time the thing was issued and the time it is judged at are before the later of the certificate's own date and
 * the confirmed block time; and never when the replacement reported the key as compromised.
 */
export function keyFor(
  periods: readonly PeriodView[],
  signedBy: (key: Uint8Array) => boolean,
  at: bigint,
  issuedAt: bigint,
): { key: Uint8Array } | { reason: string } {
  let reason = "card_signature";
  for (let i = periods.length - 1; i >= 0; i--) {
    const p = periods[i] as PeriodView;
    if (!signedBy(p.key)) continue;
    const c = p.retiredBy;
    if (c === null) return { key: p.key };
    if (c.reason === v2.ROTATION_REASON.compromised) {
      reason = "key_compromised";
      continue;
    }
    if (p.rotatedAt === null) {
      reason = "rotation_unconfirmed";
      continue;
    }
    if (at < p.rotatedAt && issuedAt < p.rotatedAt) return { key: p.key };
    reason = "key_retired";
  }
  return { reason };
}

const b64 = (s: unknown, what: string, maxBytes: number): Uint8Array => {
  if (typeof s !== "string" || !B64URL.test(s) || s.length > Math.ceil((maxBytes * 4) / 3) + 4)
    throw bad(`${what} must be a base64url string within the size limit`);
  return new Uint8Array(Buffer.from(s, "base64url"));
};
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

export class ReceiptService {
  private readonly s: ReceiptSettings;
  private readonly w = new Windows();
  private gate: Promise<unknown> = Promise.resolve();

  constructor(private readonly d: ReceiptDeps) {
    this.s = { ...DEFAULT_RECEIPT_SETTINGS, ...d.settings };
    // an account's allowance follows the device one unless it is set: one key signing more cards gains nothing
    if (d.settings?.perAccountPerDay === undefined)
      this.s.perAccountPerDay = 3 * this.s.perDevicePerDay;
  }

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.gate.then(fn, fn);
    this.gate = run.catch(() => undefined);
    return run;
  }

  // ---- intake ---------------------------------------------------------------------------------------------------------

  async submit(body: unknown, client: ClientId): Promise<SubmitResult> {
    const now = this.d.clock.now();
    // counted BEFORE any work: every check below costs signature verifications and chain reads
    const wait = this.w.wait(`req:${client.key}`, 1, HOUR, this.s.requestsPerHour, now);
    if (wait > 0) throw new ApiError("RATE_LIMITED", "too many receipt requests, slow down", wait);
    const aggWait = this.w.wait("req:*", 1, HOUR, this.s.aggregateRequestsPerHour, now);
    if (aggWait > 0)
      throw new ApiError("RATE_LIMITED", "the receipt service is busy, try again later", aggWait);
    this.w.add(`req:${client.key}`, 1, HOUR, now);
    this.w.add("req:*", 1, HOUR, now);
    const refused = this.w.wait(`rej:${client.key}`, 1, HOUR, this.s.rejectedPerHour, now);
    if (refused > 0)
      throw new ApiError("RATE_LIMITED", "too many refused receipts from this client", refused);

    if (typeof body !== "object" || body === null || Array.isArray(body))
      throw bad("request must be an object");
    const req = body as Record<string, unknown>;
    for (const k of Object.keys(req)) if (!REQUEST_FIELDS.has(k)) throw bad(`unknown field "${k}"`);
    if (typeof req.roomId !== "string" || !HEX32.test(req.roomId))
      throw bad("roomId must be 64 lowercase hex characters");
    const roomId = req.roomId;
    if (
      !Array.isArray(req.receipts) ||
      req.receipts.length < 1 ||
      req.receipts.length > v2.MAX_REQUEST_RECEIPTS
    )
      throw bad(`receipts must hold 1 to ${v2.MAX_REQUEST_RECEIPTS} entries`);
    const listField = (k: string, max: number, optional = false): unknown[] => {
      const v = req[k];
      if (v === undefined && optional) return [];
      if (!Array.isArray(v) || v.length > max) throw bad(`${k} must be a list of at most ${max}`);
      return v;
    };
    const cardList = listField("cards", MAX_CARDS);
    const listList = listField("lists", MAX_LISTS);
    const certList = listField("rotations", MAX_CERTS, true);
    const manifestList = listField("manifests", MAX_MANIFESTS, true);

    const raw = req.receipts.map((r, i) => {
      if (typeof r !== "object" || r === null || Object.keys(r).join() !== "receiptBytes")
        throw bad(`receipts[${i}] must be { receiptBytes }`);
      return b64((r as { receiptBytes: unknown }).receiptBytes, `receipts[${i}]`, 8 * 1024);
    });
    const cards = new Map<
      string,
      { bytes: Uint8Array; card: ReturnType<typeof v2.decodeDeviceCard> }
    >();
    for (const [i, c] of cardList.entries()) {
      const bytes = b64(c, `cards[${i}]`, 16 * 1024 + 4700);
      try {
        cards.set(hex(v2.deviceCardHash(bytes)), { bytes, card: v2.decodeDeviceCard(bytes) });
      } catch {
        throw bad(`cards[${i}] is not a device card`);
      }
    }
    // The lists the request brings; the newest list this sponsor holds for an account is what a receipt is judged against.
    const offered = new Map<string, ReturnType<typeof v2.decodeDeviceList>>();
    for (const [i, l] of listList.entries()) {
      try {
        const list = v2.decodeDeviceList(b64(l, `lists[${i}]`, 64 * 1024));
        const prev = offered.get(list.account);
        if (!prev || list.seq > prev.seq) offered.set(list.account, list);
      } catch (e) {
        if (e instanceof ApiError) throw e;
        throw bad(`lists[${i}] is not a device list`);
      }
    }
    // key rotations the accounts made, so a card signed by a key that was replaced since can still be judged as of its time
    const certs = new Map<string, v2.RotationCert[]>();
    for (const [i, c] of certList.entries()) {
      try {
        const cert = v2.decodeRotationCert(b64(c, `rotations[${i}]`, 24 * 1024));
        certs.set(cert.account, [...(certs.get(cert.account) ?? []), cert]);
      } catch (e) {
        if (e instanceof ApiError) throw e;
        throw bad(`rotations[${i}] is not a rotation certificate`);
      }
    }
    const manifests: { bytes: Uint8Array }[] = manifestList.map((m, i) => ({
      bytes: b64(m, `manifests[${i}]`, MAX_MANIFEST_BYTES),
    }));

    // the room, once: the sponsor must be its relayer and it must be taking writes
    let flags: number;
    let roles: number;
    try {
      flags = await this.d.chain.getRoomFlags(roomId);
      roles = await this.d.chain.roleOf(roomId, this.d.relayer);
    } catch {
      throw unavailable();
    }
    if ((roles & ROLE_RELAYER) === 0)
      throw new ApiError("FORBIDDEN", "this sponsor is not the relayer for that room");
    if ((flags & ROOM_FLAG_RECEIPTS_REQUIRED) === 0)
      throw new ApiError("CONFLICT", "that room does not use access receipts");
    if (flags & ROOM_FLAG_PAUSED) throw new ApiError("CONFLICT", "that room is paused");
    if (flags & ROOM_FLAG_MIGRATED)
      throw new ApiError("CONFLICT", "that room has moved to a newer contract");

    const dayStart = Math.floor(now / DAY) * DAY;
    if (this.d.store.createdSince(dayStart) + raw.length > this.s.maxPerDay)
      throw new ApiError("UNAVAILABLE", "the daily receipt limit is reached", 3600);
    if (this.d.store.pendingCount() + raw.length > this.s.maxPending)
      throw new ApiError("UNAVAILABLE", "too many receipts are waiting to be anchored", 600);

    // every key an account has had, newest last: its registered key and the certificates that lead to it, each replacement
    // with the time the chain confirms for it
    const periods = new Map<string, PeriodView[] | null>();
    const periodsOf = async (account: string): Promise<PeriodView[] | null> => {
      if (periods.has(account)) return periods.get(account) ?? null;
      let current: Uint8Array | null;
      try {
        current = await this.d.accountKey(account);
      } catch {
        throw unavailable();
      }
      let out: PeriodView[] | null = null;
      if (current) {
        const chain = v2.keyPeriods(account, current, certs.get(account) ?? []);
        // certificates that do not chain to the registered key are not believed: only the registered key counts then
        const base = chain.ok ? chain.periods : [{ key: current, retiredBy: null }];
        out = [];
        for (const p of base) {
          let rotatedAt: bigint | null = null;
          if (p.retiredBy && this.d.rotationTime) {
            let when: bigint | null;
            try {
              when = await this.d.rotationTime(p.retiredBy);
            } catch {
              throw unavailable();
            }
            if (when !== null)
              rotatedAt = when > p.retiredBy.effectiveTime ? when : p.retiredBy.effectiveTime;
          }
          out.push({ key: p.key, retiredBy: p.retiredBy, rotatedAt });
        }
      }
      periods.set(account, out);
      return out;
    };

    // A list is kept only when a key the account has had (judged at the list's own time) signed it. One signed by the
    // account's CURRENT key always outranks one signed by a key it has since replaced, whatever their numbers: a thief who
    // holds the old key could otherwise plant a list with an enormous number and lock the new key's lists out. Among lists
    // signed by the same kind of key the higher number wins.
    for (const [account, list] of offered) {
      const ps = await periodsOf(account);
      if (!ps) continue;
      const current = (ps[ps.length - 1] as PeriodView).key;
      const k = keyFor(
        ps,
        (key) => v2.verifyDeviceListSignature(key, list),
        list.issuedAt,
        list.issuedAt,
      );
      if ("reason" in k) continue;
      const mine = Buffer.from(k.key).equals(Buffer.from(current));
      const held = this.d.store.list(account);
      let replace = !held;
      if (held) {
        const heldList = v2.decodeDeviceList(held.bytes);
        const heldCurrent = v2.verifyDeviceListSignature(current, heldList);
        replace = mine === heldCurrent ? list.seq > held.seq : mine;
      }
      if (replace)
        this.d.store.putList(account, list.seq, Number(list.validUntil), v2.encodeDeviceList(list));
    }
    const lists = new Map<string, ReturnType<typeof v2.decodeDeviceList>>();
    for (const account of new Set([
      ...offered.keys(),
      ...[...cards.values()].map((c) => c.card.account),
    ])) {
      const held = this.d.store.list(account);
      if (held) lists.set(account, v2.decodeDeviceList(held.bytes));
    }

    // contents: a manifest the chain holds at its epoch names the content a receipt may refer to
    for (const m of manifests) await this.learnContent(roomId, m.bytes, now);

    const out: SubmitResult = { accepted: 0, duplicate: 0, rejected: [] };
    const docs = new Map<string, boolean>();
    const perDevice = new Map<string, number>();
    const perAccount = new Map<string, number>();
    const cache: JudgeCache = { card: new Map(), list: new Map(), checked: new Set() };
    let roomSoFar = this.d.store.roomSince(roomId, dayStart);
    for (const [index, bytes] of raw.entries()) {
      const verdict = await this.judge(
        bytes,
        roomId,
        cards,
        lists,
        docs,
        periodsOf,
        BigInt(now),
        async (card, account) => {
          const dev = perDevice.get(card) ?? this.d.store.cardSince(card, dayStart);
          const acct = perAccount.get(account) ?? this.d.store.accountSince(account, dayStart);
          const room = roomSoFar;
          perDevice.set(card, dev + 1);
          perAccount.set(account, acct + 1);
          roomSoFar += 1;
          if (dev >= this.s.perDevicePerDay) return "device_quota";
          if (acct >= this.s.perAccountPerDay) return "account_quota";
          if (room >= this.s.perRoomPerDay) return "room_quota";
          return null;
        },
        cache,
      );
      if (typeof verdict === "string") {
        out.rejected.push({ index, reason: verdict });
        continue;
      }
      const { receipt } = verdict;
      const stored = this.d.store.insert({
        leaf: hex(v2.receiptLeaf(bytes)),
        body: hex(v2.encodeReceiptBody(receipt)),
        roomId,
        ts: Number(receipt.ts),
        signed: bytes,
        createdAt: now,
        card: hex(receipt.deviceCardHash),
        account: cards.get(hex(receipt.deviceCardHash))?.card.account ?? "",
      });
      if (stored) out.accepted++;
      else out.duplicate++;
    }
    if (out.rejected.length > 0) this.w.add(`rej:${client.key}`, out.rejected.length, HOUR, now);
    return out;
  }

  /** Remembers the content of a manifest, but only when the chain anchored exactly this manifest at its epoch. */
  private async learnContent(
    roomId: string,
    manifestBytes: Uint8Array,
    now: number,
  ): Promise<void> {
    let m: ReturnType<typeof v2.decodeManifest>;
    try {
      m = v2.decodeManifest(manifestBytes);
    } catch {
      throw bad("a manifest is not in its canonical form");
    }
    if (hex(m.roomId) !== roomId || m.epoch > BigInt(Number.MAX_SAFE_INTEGER)) return;
    const hash = v2.manifestHashOfBytes(manifestBytes);
    const doc = hex(m.epoch === 0n ? v2.docIdEpoch0(m.roomId, hash) : m.docIdField);
    let onChain: string | null;
    try {
      onChain = await this.d.chain.getAnchoredHash(roomId, doc, Number(m.epoch));
    } catch {
      throw unavailable();
    }
    if (onChain !== null && onChain.toLowerCase().replace(/^0x/, "") === hex(hash))
      this.d.store.putContent(roomId, doc, hex(m.body.contentId), Number(m.epoch), now);
  }

  /** The reason a receipt is refused, or the checked receipt. Chain read failures end the whole request (503). */
  private async judge(
    bytes: Uint8Array,
    roomId: string,
    cards: Map<string, { bytes: Uint8Array; card: ReturnType<typeof v2.decodeDeviceCard> }>,
    lists: Map<string, ReturnType<typeof v2.decodeDeviceList>>,
    docs: Map<string, boolean>,
    periodsOf: (account: string) => Promise<PeriodView[] | null>,
    now: bigint,
    withinQuota: (card: string, account: string) => Promise<string | null>,
    cache: JudgeCache,
  ): Promise<string | { receipt: v2.Receipt }> {
    let receipt: v2.Receipt;
    try {
      receipt = v2.decodeReceipt(bytes);
    } catch {
      return "malformed";
    }
    if (hex(receipt.roomId) !== roomId) return "wrong_room";
    // age first: it costs nothing
    if (receipt.ts + v2.MAX_RECEIPT_AGE_SECONDS < now) return "too_old";
    if (receipt.ts > now + v2.MAX_RECEIPT_FUTURE_SECONDS) return "in_the_future";
    const held = cards.get(hex(receipt.deviceCardHash));
    if (!held) return "card_missing";
    const { card } = held;
    // the content must be one the chain's anchored manifests of this document name
    if (!this.d.store.hasContent(roomId, hex(receipt.docId), hex(receipt.contentId)))
      return "content_unknown";
    const over = await withinQuota(hex(receipt.deviceCardHash), card.account);
    if (over) return over;
    const ps = await periodsOf(card.account);
    if (!ps) return "account_key_missing";
    // The card must be signed by a key the account had AT THE RECEIPT'S TIME (a key it has since replaced counts only up to
    // its replacement, and never when it was reported compromised: with that key an attacker can date anything).
    const cardHash = hex(receipt.deviceCardHash);
    // Which of the account's keys signed the card or the list is checked once per request (it costs a signature check). WHEN
    // that key may be believed depends on the receipt, so it is judged for every receipt on its own.
    const signedBy =
      (memo: Map<string, boolean>, check: (k: Uint8Array) => boolean) => (k: Uint8Array) => {
        const id = hex(k.subarray(0, 32)) + hex(k.subarray(k.length - 32));
        let ok = memo.get(id);
        if (ok === undefined) {
          ok = check(k);
          memo.set(id, ok);
        }
        return ok;
      };
    const cardMemo = cache.card.get(cardHash) ?? new Map<string, boolean>();
    cache.card.set(cardHash, cardMemo);
    const cardKey = keyFor(
      ps,
      signedBy(cardMemo, (k) => v2.verifyDeviceCardSignature(k, card)),
      receipt.ts,
      card.issuedAt,
    );
    if ("reason" in cardKey) return cardKey.reason;
    // the device list: the newest one held, signed by a key the account had when it was issued
    const list = lists.get(card.account);
    if (!list) return "list_required";
    if (list.account !== card.account) return "list_invalid";
    const listMemo = cache.list.get(card.account) ?? new Map<string, boolean>();
    cache.list.set(card.account, listMemo);
    const listKey = keyFor(
      ps,
      signedBy(listMemo, (k) => v2.verifyDeviceListSignature(k, list)),
      list.issuedAt,
      list.issuedAt,
    );
    if ("reason" in listKey)
      return listKey.reason === "card_signature" ? "list_invalid" : listKey.reason;
    if (!v2.deviceListCovers(list, receipt.ts, receipt.deviceCardHash)) return "not_listed";
    if (list.validUntil < now) return "list_expired";
    if (cache.checked.has(cardHash)) {
      // This card already passed the codec's whole check in this request: what is left per receipt is its own age, the card's
      // validity at its time and its signature (a junk receipt costs one verification, not three).
      if (!v2.deviceCardValidAt(card, receipt.ts)) return "card_not_valid_at_ts";
      if (!v2.verifyReceiptSignature(card.receiptKey, receipt)) return "signature_invalid";
    } else {
      // the codec's own verdict for the first receipt of each card: age, capability, validity, both signatures
      const verdict = v2.verifyReceipt({
        receipt: bytes,
        card: held.bytes,
        accountPublicKey: cardKey.key,
        list,
        listPublicKey: listKey.key,
        now,
      });
      // a bad receipt signature is the last check: the card itself passed everything before it
      if (verdict.ok || verdict.reason === "signature_invalid") cache.checked.add(cardHash);
      if (!verdict.ok) return verdict.reason;
    }
    const docKey = hex(receipt.docId);
    let anchored = docs.get(docKey);
    if (anchored === undefined) {
      try {
        anchored = (await this.d.chain.getDocument(roomId, docKey)).status !== 0;
      } catch {
        throw unavailable();
      }
      docs.set(docKey, anchored);
    }
    if (!anchored) return "document_not_anchored";
    return { receipt };
  }

  // ---- anchoring ------------------------------------------------------------------------------------------------------

  /**
   * One pass. A batch whose send began is first looked for on the chain (`ReceiptsAnchored` with its root, count and window):
   * if it landed it is marked anchored and NOT sent again, so a crash or a lost answer cannot anchor a root twice. Batches
   * that were built but not yet confirmed are then sent, and each room whose oldest waiting receipt is old enough gets a
   * batch. The batch is written down, with the block it was made at, before anything is sent. Does nothing while the day's
   * fee budget is used up.
   */
  flush(): Promise<{ anchored: number; failed: number }> {
    return this.exclusive(async () => {
      const tally = { anchored: 0, failed: 0 };
      const now = this.d.clock.now();
      if (this.d.spend.stopped()) {
        this.d.log?.("receipts_budget_stopped");
        return tally;
      }
      for (const row of this.d.store.dueBatches(now)) {
        if (this.d.spend.stopped()) break;
        await this.send(row, tally);
      }
      for (const room of this.d.store.pendingRooms()) {
        if (this.d.spend.stopped()) break;
        const full = room.n >= v2.MAX_BATCH_RECEIPTS;
        if (!full && room.oldest + this.s.intervalSeconds > now) continue;
        const rows = this.d.store.pending(room.roomId, v2.MAX_BATCH_RECEIPTS);
        if (rows.length === 0) continue;
        let batch: v2.ReceiptBatch;
        try {
          batch = v2.buildReceiptBatch(rows.map((r) => r.signed));
        } catch {
          // a stored receipt that no longer builds (it cannot: each was decoded on intake): do not loop on it
          this.d.log?.("receipts_batch_refused", { room: room.roomId.slice(0, 8) });
          continue;
        }
        let startBlock: number;
        try {
          // a margin: the look for this batch's anchor starts a little before the head
          startBlock = Math.max(0, Number(await this.d.lookup.latestBlock()) - START_MARGIN_BLOCKS);
        } catch {
          this.d.log?.("receipts_chain_unavailable");
          continue;
        }
        const row: BatchRow = {
          id: randomBytes(12).toString("hex"),
          roomId: room.roomId,
          root: hex(batch.root),
          count: batch.count,
          fromTs: Number(batch.fromTs),
          toTs: Number(batch.toTs),
          state: "sending",
          attempts: 0,
          nextAt: now,
          createdAt: now,
          startBlock,
          sentAt: 0,
          txHash: null,
          block: null,
          reason: null,
        };
        this.d.store.createBatch(
          row,
          batch.entries.map((e) => hex(e.leaf)),
        );
        await this.send(row, tally);
      }
      return tally;
    });
  }

  private async send(row: BatchRow, tally: { anchored: number; failed: number }): Promise<void> {
    const now = this.d.clock.now();
    const call = {
      roomId: row.roomId,
      root: row.root,
      count: row.count,
      fromTs: BigInt(row.fromTs),
      toTs: BigInt(row.toTs),
    };
    if (row.sentAt > 0) {
      // A send began earlier: its transaction may still be waiting to be mined, or may have landed while the answer was lost.
      if (now - row.sentAt < this.s.recoveryGraceSeconds) return;
      try {
        const hit = await this.d.lookup.findReceiptsAnchored(row.roomId, BigInt(row.startBlock), {
          root: row.root,
          count: row.count,
          fromTs: call.fromTs,
          toTs: call.toTs,
        });
        if (hit) {
          this.d.store.setBatch(row.id, {
            state: "anchored",
            txHash: hit.txHash,
            block: hit.block,
            reason: null,
          });
          tally.anchored += row.count;
          this.d.log?.("receipts_found_on_chain", { count: row.count, block: hit.block });
          return;
        }
      } catch {
        // cannot tell whether it landed: sending again could anchor the root twice, so wait
        this.d.log?.("receipts_lookup_unavailable");
        this.d.store.setBatch(row.id, { nextAt: now + this.s.recoveryGraceSeconds });
        return;
      }
    }
    // written down BEFORE the send: after a crash the next pass knows a send began and looks on the chain first
    this.d.store.setBatch(row.id, { sentAt: now });
    try {
      const res = await this.d.tx.anchorReceipts(call);
      this.d.spend.record(res.feeUqor);
      this.d.store.setBatch(row.id, {
        state: "anchored",
        txHash: res.txHash,
        block: res.block,
        reason: null,
      });
      tally.anchored += row.count;
      this.d.log?.("receipts_anchored", { count: row.count, block: res.block });
    } catch (e) {
      const kind = e instanceof AnchorSubmitError ? e.kind : "unavailable";
      if (e instanceof AnchorSubmitError) this.d.spend.record(e.spentUqor);
      const attempts = row.attempts + 1;
      const tooOld = now - row.createdAt > this.s.maxBatchAgeSeconds;
      // A revert has a reason on chain: a room paused or moved for an hour is a revert too, and the receipts that were waiting
      // must not be lost with it. Only a sponsor that lost the relayer role in the room has nothing left to wait for.
      let lostRole = false;
      if (kind === "revert") {
        try {
          lostRole = ((await this.d.chain.roleOf(row.roomId, this.d.relayer)) & ROLE_RELAYER) === 0;
        } catch {
          // cannot tell: wait
        }
      }
      const giveUp = tooOld || lostRole;
      const reason = (e instanceof Error ? e.message : "failed").slice(0, 200);
      this.d.store.setBatch(row.id, {
        state: giveUp ? "failed" : "sending",
        attempts,
        nextAt:
          now +
          (kind === "revert"
            ? REVERT_RETRY_SECONDS
            : Math.min(HOUR, 60 * 2 ** Math.min(attempts, 6))),
        reason,
      });
      if (giveUp) tally.failed += row.count;
      this.d.log?.(giveUp ? "receipts_batch_failed" : "receipts_batch_retry", {
        count: row.count,
        attempts,
        kind,
      });
    }
  }

  // ---- proofs and housekeeping ----------------------------------------------------------------------------------------

  /** The inclusion proof of a receipt (by its leaf hash) once its batch is anchored. */
  proof(leaf: string):
    | { state: "pending" | "sending" | "failed" }
    | {
        state: "anchored";
        proof: string;
        anchor: {
          roomId: string;
          root: string;
          count: number;
          fromTs: number;
          toTs: number;
          txHash: string;
          block: number;
        };
      } {
    if (!HEX32.test(leaf)) throw new ApiError("NOT_FOUND", "no such receipt");
    const r = this.d.store.byLeaf(leaf);
    if (!r) throw new ApiError("NOT_FOUND", "no such receipt");
    if (r.batch === null || r.idx === null) return { state: "pending" };
    const batch = this.d.store.batch(r.batch);
    if (!batch) return { state: "pending" };
    if (batch.state !== "anchored") return { state: batch.state };
    const leaves = this.d.store
      .leavesOf(batch.id)
      .map((h) => new Uint8Array(Buffer.from(h, "hex")));
    const proof = v2.encodeInclusion({
      signed: r.signed,
      index: r.idx,
      count: batch.count,
      path: v2.receiptPath(leaves, r.idx),
    });
    return {
      state: "anchored",
      proof: Buffer.from(proof).toString("base64url"),
      anchor: {
        roomId: batch.roomId,
        root: batch.root,
        count: batch.count,
        fromTs: batch.fromTs,
        toTs: batch.toTs,
        txHash: batch.txHash as string,
        block: batch.block as number,
      },
    };
  }

  /** Forgets receipts whose batch ended long ago. */
  sweep(): number {
    this.d.store.purgeLists(this.d.clock.now() - this.s.retentionDays * DAY);
    this.d.store.purgeContents(this.d.clock.now() - this.s.retentionDays * DAY);
    return this.d.store.purgeEnded(this.d.clock.now() - this.s.retentionDays * DAY);
  }

  stats(): { pending: number; sending: number; anchored: number; failed: number } {
    const c = this.d.store.batchCounts();
    return {
      pending: this.d.store.pendingCount(),
      sending: c.sending,
      anchored: c.anchored,
      failed: c.failed,
    };
  }
}
