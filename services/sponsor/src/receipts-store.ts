// The receipt batcher's own database: signed access receipts waiting for their hourly anchor, the batches built from them
// (with each receipt's place in the tree, so an inclusion proof can be served), and nothing else. A signed receipt is
// public-by-design data (a device's statement that it fetched a blob); it holds no key and no plaintext.
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

export type BatchState = "sending" | "anchored" | "failed";

export interface BatchRow {
  id: string;
  /** 64 lowercase hex, no 0x. */
  roomId: string;
  root: string;
  count: number;
  fromTs: number;
  toTs: number;
  state: BatchState;
  attempts: number;
  /** Unix seconds: not before this. */
  nextAt: number;
  createdAt: number;
  /** The chain's head when the batch was made: a look for its anchor starts there. */
  startBlock: number;
  /** Unix seconds when the last send began, 0 when none has. */
  sentAt: number;
  txHash: string | null;
  block: number | null;
  reason: string | null;
}

export interface StoredReceipt {
  leaf: string;
  roomId: string;
  ts: number;
  signed: Uint8Array;
  batch: string | null;
  idx: number | null;
}

const MIGRATIONS = [
  `CREATE TABLE receipts(
    leaf TEXT PRIMARY KEY, body TEXT NOT NULL UNIQUE, room TEXT NOT NULL, ts INTEGER NOT NULL, signed BLOB NOT NULL,
    created_at INTEGER NOT NULL, batch TEXT, idx INTEGER);
   CREATE INDEX receipts_pending ON receipts(batch, room, created_at);
   CREATE INDEX receipts_batch ON receipts(batch, idx);
   CREATE TABLE batches(
    id TEXT PRIMARY KEY, room TEXT NOT NULL, root TEXT NOT NULL, count INTEGER NOT NULL, from_ts INTEGER NOT NULL,
    to_ts INTEGER NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL, tx_hash TEXT, block INTEGER, reason TEXT);
   CREATE INDEX batches_due ON batches(state, next_at);`,
  // the newest device list held per account (a receipt is refused when a newer list than the request's leaves its card out),
  // and the card behind each receipt (a device's receipts per day are limited)
  `ALTER TABLE receipts ADD COLUMN card TEXT NOT NULL DEFAULT '';
   CREATE INDEX receipts_card ON receipts(card, created_at);
   CREATE TABLE device_lists(account TEXT PRIMARY KEY, seq TEXT NOT NULL, valid_until INTEGER NOT NULL, bytes BLOB NOT NULL);`,
  // a batch records the block it was made at and when its send began (write-ahead: before a re-send the chain is asked whether
  // it already landed), and the contents the chain's anchored manifests name (a receipt must name one of them)
  `ALTER TABLE batches ADD COLUMN start_block INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE batches ADD COLUMN sent_at INTEGER NOT NULL DEFAULT 0;
   CREATE TABLE contents(room TEXT NOT NULL, doc TEXT NOT NULL, content_id TEXT NOT NULL, epoch INTEGER NOT NULL,
     seen_at INTEGER NOT NULL, PRIMARY KEY(room, doc, content_id));`,
  // the account behind each receipt (an account may not multiply its allowance by signing more device cards)
  `ALTER TABLE receipts ADD COLUMN account TEXT NOT NULL DEFAULT '';
   CREATE INDEX receipts_account ON receipts(account, created_at);
   CREATE INDEX receipts_room_day ON receipts(room, created_at);`,
];

type R = Record<string, unknown>;
const toBatch = (r: R): BatchRow => ({
  id: r.id as string,
  roomId: r.room as string,
  root: r.root as string,
  count: r.count as number,
  fromTs: r.from_ts as number,
  toTs: r.to_ts as number,
  state: r.state as BatchState,
  attempts: r.attempts as number,
  nextAt: r.next_at as number,
  createdAt: r.created_at as number,
  startBlock: r.start_block as number,
  sentAt: r.sent_at as number,
  txHash: (r.tx_hash as string | null) ?? null,
  block: (r.block as number | null) ?? null,
  reason: (r.reason as string | null) ?? null,
});
const toReceipt = (r: R): StoredReceipt => ({
  leaf: r.leaf as string,
  roomId: r.room as string,
  ts: r.ts as number,
  signed: new Uint8Array(r.signed as Uint8Array),
  batch: (r.batch as string | null) ?? null,
  idx: (r.idx as number | null) ?? null,
});

export class ReceiptStore {
  private readonly db: DatabaseSync;
  constructor(path: string) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path);
    this.db.exec(
      "PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA synchronous = FULL;",
    );
    const v = (this.db.prepare("PRAGMA user_version").get() as { user_version: number })
      .user_version;
    for (let i = v; i < MIGRATIONS.length; i++) {
      this.db.exec("BEGIN");
      try {
        this.db.exec(MIGRATIONS[i] as string);
        this.db.exec(`PRAGMA user_version = ${i + 1}`);
        this.db.exec("COMMIT");
      } catch (e) {
        this.db.exec("ROLLBACK");
        throw e;
      }
    }
  }

  tx<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const out = fn();
      this.db.exec("COMMIT");
      return out;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  /**
   * True when the receipt is now waiting for a batch: it is new, or the same event whose earlier batch was given up on (the
   * device sending it again gets it anchored). False when the same event is already held and still has its chance.
   */
  insert(r: {
    leaf: string;
    body: string;
    roomId: string;
    ts: number;
    signed: Uint8Array;
    createdAt: number;
    /** deviceCardHash, 64 hex. */
    card: string;
    account: string;
  }): boolean {
    const res = this.db
      .prepare(
        "INSERT OR IGNORE INTO receipts(leaf, body, room, ts, signed, created_at, card, account) VALUES(?,?,?,?,?,?,?,?)",
      )
      .run(r.leaf, r.body, r.roomId, r.ts, r.signed, r.createdAt, r.card, r.account);
    if (Number(res.changes) === 1) return true;
    const again = this.db
      .prepare(
        `UPDATE receipts SET batch = NULL, idx = NULL, created_at = ?
         WHERE body = ? AND batch IN (SELECT id FROM batches WHERE state = 'failed')`,
      )
      .run(r.createdAt, r.body);
    return Number(again.changes) === 1;
  }

  /** Receipts held for an account, or for a room, since a time. */
  accountSince(account: string, t: number): number {
    return (
      this.db
        .prepare("SELECT COUNT(*) AS n FROM receipts WHERE account = ? AND created_at >= ?")
        .get(account, t) as { n: number }
    ).n;
  }
  roomSince(room: string, t: number): number {
    return (
      this.db
        .prepare("SELECT COUNT(*) AS n FROM receipts WHERE room = ? AND created_at >= ?")
        .get(room, t) as { n: number }
    ).n;
  }

  /** Receipts held for a device since a time. */
  cardSince(card: string, t: number): number {
    return (
      this.db
        .prepare("SELECT COUNT(*) AS n FROM receipts WHERE card = ? AND created_at >= ?")
        .get(card, t) as { n: number }
    ).n;
  }

  /** The newest device list held for an account. */
  list(account: string): { seq: bigint; bytes: Uint8Array } | undefined {
    const r = this.db
      .prepare("SELECT seq, bytes FROM device_lists WHERE account = ?")
      .get(account) as R | undefined;
    return r && { seq: BigInt(r.seq as string), bytes: new Uint8Array(r.bytes as Uint8Array) };
  }
  putList(account: string, seq: bigint, validUntil: number, bytes: Uint8Array): void {
    this.db
      .prepare(
        `INSERT INTO device_lists(account, seq, valid_until, bytes) VALUES(?,?,?,?)
         ON CONFLICT(account) DO UPDATE SET seq = excluded.seq, valid_until = excluded.valid_until, bytes = excluded.bytes`,
      )
      .run(account, String(seq), validUntil, bytes);
  }
  /** A content the chain's anchored manifest of a document names (checked against the chain before it is put here). */
  putContent(room: string, doc: string, contentId: string, epoch: number, now: number): void {
    this.db
      .prepare(
        "INSERT OR IGNORE INTO contents(room, doc, content_id, epoch, seen_at) VALUES(?,?,?,?,?)",
      )
      .run(room, doc, contentId, epoch, now);
  }
  hasContent(room: string, doc: string, contentId: string): boolean {
    return (
      this.db
        .prepare("SELECT 1 AS x FROM contents WHERE room = ? AND doc = ? AND content_id = ?")
        .get(room, doc, contentId) !== undefined
    );
  }
  purgeContents(seenBefore: number): number {
    return Number(
      this.db.prepare("DELETE FROM contents WHERE seen_at < ?").run(seenBefore).changes,
    );
  }
  purgeLists(expiredBefore: number): number {
    return Number(
      this.db.prepare("DELETE FROM device_lists WHERE valid_until < ?").run(expiredBefore).changes,
    );
  }

  pendingCount(): number {
    return (
      this.db.prepare("SELECT COUNT(*) AS n FROM receipts WHERE batch IS NULL").get() as {
        n: number;
      }
    ).n;
  }
  createdSince(t: number): number {
    return (
      this.db.prepare("SELECT COUNT(*) AS n FROM receipts WHERE created_at >= ?").get(t) as {
        n: number;
      }
    ).n;
  }

  /** Rooms with receipts that are not in a batch yet, with how many and since when. */
  pendingRooms(): { roomId: string; n: number; oldest: number }[] {
    return (
      this.db
        .prepare(
          "SELECT room, COUNT(*) AS n, MIN(created_at) AS oldest FROM receipts WHERE batch IS NULL GROUP BY room",
        )
        .all() as R[]
    ).map((r) => ({ roomId: r.room as string, n: r.n as number, oldest: r.oldest as number }));
  }

  /** The oldest unbatched receipts of a room. */
  pending(roomId: string, limit: number): StoredReceipt[] {
    return (
      this.db
        .prepare(
          "SELECT * FROM receipts WHERE batch IS NULL AND room = ? ORDER BY created_at, leaf LIMIT ?",
        )
        .all(roomId, limit) as R[]
    ).map(toReceipt);
  }

  /** Records a batch and puts its receipts in it, in tree order, in one transaction. */
  createBatch(row: BatchRow, leavesInOrder: string[]): void {
    this.tx(() => {
      this.db
        .prepare(
          `INSERT INTO batches(id, room, root, count, from_ts, to_ts, state, attempts, next_at, created_at, start_block)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
        )
        .run(
          row.id,
          row.roomId,
          row.root,
          row.count,
          row.fromTs,
          row.toTs,
          row.state,
          row.attempts,
          row.nextAt,
          row.createdAt,
          row.startBlock,
        );
      const up = this.db.prepare("UPDATE receipts SET batch = ?, idx = ? WHERE leaf = ?");
      leavesInOrder.forEach((leaf, i) => {
        up.run(row.id, i, leaf);
      });
    });
  }

  batch(id: string): BatchRow | undefined {
    const r = this.db.prepare("SELECT * FROM batches WHERE id = ?").get(id) as R | undefined;
    return r && toBatch(r);
  }
  dueBatches(now: number): BatchRow[] {
    return (
      this.db
        .prepare(
          "SELECT * FROM batches WHERE state = 'sending' AND next_at <= ? ORDER BY created_at",
        )
        .all(now) as R[]
    ).map(toBatch);
  }
  setBatch(
    id: string,
    f: Partial<
      Pick<BatchRow, "state" | "attempts" | "nextAt" | "sentAt" | "txHash" | "block" | "reason">
    >,
  ): void {
    const cur = this.batch(id);
    if (!cur) return;
    const n = { ...cur, ...f };
    this.db
      .prepare(
        "UPDATE batches SET state = ?, attempts = ?, next_at = ?, sent_at = ?, tx_hash = ?, block = ?, reason = ? WHERE id = ?",
      )
      .run(n.state, n.attempts, n.nextAt, n.sentAt, n.txHash, n.block, n.reason, id);
  }
  batchCounts(): Record<BatchState, number> {
    const out: Record<BatchState, number> = { sending: 0, anchored: 0, failed: 0 };
    for (const r of this.db
      .prepare("SELECT state, COUNT(*) AS n FROM batches GROUP BY state")
      .all() as R[])
      out[r.state as BatchState] = r.n as number;
    return out;
  }

  byLeaf(leaf: string): StoredReceipt | undefined {
    const r = this.db.prepare("SELECT * FROM receipts WHERE leaf = ?").get(leaf) as R | undefined;
    return r && toReceipt(r);
  }
  /** The leaf hashes of a batch in tree order. */
  leavesOf(batch: string): string[] {
    return (
      this.db.prepare("SELECT leaf FROM receipts WHERE batch = ? ORDER BY idx").all(batch) as R[]
    ).map((r) => r.leaf as string);
  }

  /** Forgets the receipts of batches that ended (anchored or failed) before a time. The batch rows stay. */
  purgeEnded(before: number): number {
    const res = this.db
      .prepare(
        `DELETE FROM receipts WHERE batch IN (SELECT id FROM batches WHERE state != 'sending' AND created_at < ?)`,
      )
      .run(before);
    return Number(res.changes);
  }

  /** A cheap read: throws when the database cannot be used (for the readiness probe). */
  ping(): void {
    this.db.prepare("SELECT 1").get();
  }

  close(): void {
    this.db.close();
  }
}
