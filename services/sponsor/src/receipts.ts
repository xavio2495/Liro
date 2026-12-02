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

export { ReceiptStore };

const ROOM_FLAG_RECEIPTS_REQUIRED = 8;
const ROOM_FLAG_MIGRATED = 1 << 14;
const ROOM_FLAG_PAUSED = 1 << 15;
const HOUR = 3600;
const DAY = 86_400;
const MAX_CARDS = 64;
const MAX_LISTS = 64;
const MAX_ATTEMPTS_REVERT = 3;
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
  /** Receipts one device (card) may have accepted per UTC day: one device can sign the same event many times with other times. */
  perDevicePerDay: number;
  /** Days a receipt is kept after its batch ended (it is needed to serve its inclusion proof). */
  retentionDays: number;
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
  retentionDays: 90,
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

export interface ReceiptDeps {
  store: ReceiptStore;
  chain: AnchorChain;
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
    this.w.add(`req:${client.key}`, 1, HOUR, now);
    const refused = this.w.wait(`rej:${client.key}`, 1, HOUR, this.s.rejectedPerHour, now);
    if (refused > 0)
      throw new ApiError("RATE_LIMITED", "too many refused receipts from this client", refused);

    if (typeof body !== "object" || body === null || Array.isArray(body))
      throw bad("request must be an object");
    const req = body as Record<string, unknown>;
    for (const k of Object.keys(req))
      if (k !== "roomId" && k !== "receipts" && k !== "cards" && k !== "lists")
        throw bad(`unknown field "${k}"`);
    if (typeof req.roomId !== "string" || !HEX32.test(req.roomId))
      throw bad("roomId must be 64 lowercase hex characters");
    const roomId = req.roomId;
    if (
      !Array.isArray(req.receipts) ||
      req.receipts.length < 1 ||
      req.receipts.length > v2.MAX_REQUEST_RECEIPTS
    )
      throw bad(`receipts must hold 1 to ${v2.MAX_REQUEST_RECEIPTS} entries`);
    if (!Array.isArray(req.cards) || req.cards.length > MAX_CARDS)
      throw bad(`cards must be a list of at most ${MAX_CARDS}`);
    if (!Array.isArray(req.lists) || req.lists.length > MAX_LISTS)
      throw bad(`lists must be a list of at most ${MAX_LISTS}`);

    const raw = req.receipts.map((r, i) => {
      if (typeof r !== "object" || r === null || Object.keys(r).join() !== "receiptBytes")
        throw bad(`receipts[${i}] must be { receiptBytes }`);
      return b64((r as { receiptBytes: unknown }).receiptBytes, `receipts[${i}]`, 8 * 1024);
    });
    const cards = new Map<string, { bytes: Uint8Array; account: string }>();
    for (const [i, c] of req.cards.entries()) {
      const bytes = b64(c, `cards[${i}]`, 16 * 1024 + 4700);
      let card: ReturnType<typeof v2.decodeDeviceCard>;
      try {
        card = v2.decodeDeviceCard(bytes);
      } catch {
        throw bad(`cards[${i}] is not a device card`);
      }
      cards.set(hex(v2.deviceCardHash(bytes)), { bytes, account: card.account });
    }
    // The lists the request brings; the newest list this sponsor holds for an account is what a receipt is judged against.
    const offered = new Map<string, ReturnType<typeof v2.decodeDeviceList>>();
    for (const [i, l] of req.lists.entries()) {
      const bytes = b64(l, `lists[${i}]`, 64 * 1024);
      try {
        const list = v2.decodeDeviceList(bytes);
        const prev = offered.get(list.account);
        if (!prev || list.seq > prev.seq) offered.set(list.account, list);
      } catch {
        throw bad(`lists[${i}] is not a device list`);
      }
    }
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

    const keys = new Map<string, Uint8Array | null>();
    const keyOf = async (account: string): Promise<Uint8Array | null> => {
      let k = keys.get(account);
      if (k === undefined) {
        try {
          k = await this.d.accountKey(account);
        } catch {
          throw unavailable();
        }
        keys.set(account, k);
      }
      return k;
    };
    // a list is kept only when the account's registered key signed it, and only when it is newer than the one held
    for (const [account, list] of offered) {
      const key = await keyOf(account);
      if (!key || !v2.verifyDeviceListSignature(key, list)) continue;
      const held = this.d.store.list(account);
      if (!held || list.seq > held.seq)
        this.d.store.putList(account, list.seq, Number(list.validUntil), v2.encodeDeviceList(list));
    }
    const lists = new Map<string, ReturnType<typeof v2.decodeDeviceList>>();
    for (const account of offered.keys()) {
      const held = this.d.store.list(account);
      if (held) lists.set(account, v2.decodeDeviceList(held.bytes));
    }

    const dayStart = Math.floor(now / DAY) * DAY;
    if (this.d.store.createdSince(dayStart) + raw.length > this.s.maxPerDay)
      throw new ApiError("UNAVAILABLE", "the daily receipt limit is reached", 3600);
    if (this.d.store.pendingCount() + raw.length > this.s.maxPending)
      throw new ApiError("UNAVAILABLE", "too many receipts are waiting to be anchored", 600);

    const out: SubmitResult = { accepted: 0, duplicate: 0, rejected: [] };
    const docs = new Map<string, boolean>();
    const perDevice = new Map<string, number>();
    for (const [index, bytes] of raw.entries()) {
      const reason = await this.judge(
        bytes,
        roomId,
        cards,
        lists,
        docs,
        keyOf,
        BigInt(now),
        async (card) => {
          const n = perDevice.get(card) ?? this.d.store.cardSince(card, dayStart);
          perDevice.set(card, n + 1);
          return n < this.s.perDevicePerDay;
        },
      );
      if (typeof reason === "string") {
        out.rejected.push({ index, reason });
        continue;
      }
      const { receipt } = reason;
      const stored = this.d.store.insert({
        leaf: hex(v2.receiptLeaf(bytes)),
        body: hex(v2.encodeReceiptBody(receipt)),
        roomId,
        ts: Number(receipt.ts),
        signed: bytes,
        createdAt: now,
        card: hex(receipt.deviceCardHash),
      });
      if (stored) out.accepted++;
      else out.duplicate++;
    }
    if (out.rejected.length > 0) this.w.add(`rej:${client.key}`, out.rejected.length, HOUR, now);
    return out;
  }

  /** The reason a receipt is refused, or the checked receipt. Chain read failures end the whole request (503). */
  private async judge(
    bytes: Uint8Array,
    roomId: string,
    cards: Map<string, { bytes: Uint8Array; account: string }>,
    lists: Map<string, ReturnType<typeof v2.decodeDeviceList>>,
    docs: Map<string, boolean>,
    keyOf: (account: string) => Promise<Uint8Array | null>,
    now: bigint,
    withinQuota: (card: string) => Promise<boolean>,
  ): Promise<string | { receipt: v2.Receipt }> {
    let receipt: v2.Receipt;
    try {
      receipt = v2.decodeReceipt(bytes);
    } catch {
      return "malformed";
    }
    if (hex(receipt.roomId) !== roomId) return "wrong_room";
    const card = cards.get(hex(receipt.deviceCardHash));
    if (!card) return "card_missing";
    const list = lists.get(card.account);
    // the key the card must be signed by: the account's registered key, read once per request
    const accountKey = await keyOf(card.account);
    if (!accountKey) return "account_key_missing";
    if (!(await withinQuota(hex(receipt.deviceCardHash)))) return "device_quota";
    // the cheap, offline checks first; the document is a chain read, so it comes after them
    const verdict = v2.verifyReceipt({
      receipt: bytes,
      card: card.bytes,
      accountPublicKey: accountKey,
      now,
      ...(list ? { list } : {}),
    });
    if (!verdict.ok) return verdict.reason;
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
   * One pass: batches that were built but not yet confirmed are sent again (at-least-once: after a crash a root may be
   * anchored twice, which costs one fee and changes nothing for a verifier), then each room whose oldest waiting receipt
   * is old enough gets a batch. Does nothing while the day's fee budget is used up.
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
          txHash: null,
          block: null,
          reason: null,
        };
        // persisted before it is sent: a crash re-sends this very batch instead of building another one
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
    try {
      const res = await this.d.tx.anchorReceipts({
        roomId: row.roomId,
        root: row.root,
        count: row.count,
        fromTs: BigInt(row.fromTs),
        toTs: BigInt(row.toTs),
      });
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
      // a revert is a reason (the room paused, the role went): a few tries, then the batch is given up on
      const giveUp = tooOld || (kind === "revert" && attempts >= MAX_ATTEMPTS_REVERT);
      const reason = (e instanceof Error ? e.message : "failed").slice(0, 200);
      this.d.store.setBatch(row.id, {
        state: giveUp ? "failed" : "sending",
        attempts,
        nextAt: now + Math.min(HOUR, 60 * 2 ** Math.min(attempts, 6)),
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
