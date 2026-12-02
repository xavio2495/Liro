import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

/** The contract's AnchorOp, every id as 64 lowercase hex characters (no 0x) and the epoch as a decimal string. */
export interface AnchorOp {
  roomId: string;
  docId: string;
  epoch: string;
  manifestHash: string;
  prevManifestHash: string;
  formatVersion: number;
  memberRoot: string;
}

export type AnchorState = "queued" | "submitted" | "included" | "failed";

export interface AnchorRow {
  id: string;
  op: AnchorOp;
  state: AnchorState;
  attempts: number;
  /** Unix seconds: not before this. */
  nextAt: number;
  createdAt: number;
  txHash: string | null;
  block: number | null;
  reason: string | null;
}

const MIGRATIONS = [
  `CREATE TABLE anchors(
    id TEXT PRIMARY KEY, room TEXT NOT NULL, doc TEXT NOT NULL, epoch TEXT NOT NULL, manifest_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL, format_version INTEGER NOT NULL, member_root TEXT NOT NULL,
    state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL, created_at INTEGER NOT NULL,
    tx_hash TEXT, block INTEGER, reason TEXT,
    UNIQUE(room, doc, epoch, manifest_hash));
   CREATE INDEX anchors_due ON anchors(state, next_at, created_at);`,
  // what the sponsor spent on fees, per UTC day: the hard stop must survive a restart
  "CREATE TABLE spend(day INTEGER PRIMARY KEY, uqor INTEGER NOT NULL);",
  // which budget alerts were told on which UTC day (a restart must not tell them again)
  "CREATE TABLE alerts_told(day INTEGER NOT NULL, level TEXT NOT NULL, PRIMARY KEY(day, level));",
  // how many operations each room-signed voucher has paid for (keyed by issuer and voucherId)
  "CREATE TABLE vouchers(id TEXT PRIMARY KEY, used INTEGER NOT NULL, expires_at INTEGER NOT NULL);",
  // what each voucher ISSUER has handed out per UTC day, across all its vouchers (a room is cheap to make: one issuer must not mint unlimited budget)
  "CREATE TABLE voucher_issuers(issuer TEXT NOT NULL, day INTEGER NOT NULL, used INTEGER NOT NULL, PRIMARY KEY(issuer, day));",
];

type R = Record<string, unknown>;
const toRow = (r: R): AnchorRow => ({
  id: r.id as string,
  op: {
    roomId: r.room as string,
    docId: r.doc as string,
    epoch: r.epoch as string,
    manifestHash: r.manifest_hash as string,
    prevManifestHash: r.prev_hash as string,
    formatVersion: r.format_version as number,
    memberRoot: r.member_root as string,
  },
  state: r.state as AnchorState,
  attempts: r.attempts as number,
  nextAt: r.next_at as number,
  createdAt: r.created_at as number,
  txHash: (r.tx_hash as string | null) ?? null,
  block: (r.block as number | null) ?? null,
  reason: (r.reason as string | null) ?? null,
});

export class AnchorStore {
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

  /**
   * Counts one operation against a voucher, atomically: false when it has paid for `maxOps` already. A voucher that has
   * expired for more than a day is forgotten.
   */
  takeVoucher(
    id: string,
    maxOps: number,
    expiresAt: number,
    now: number,
    issuer?: { name: string; perDay: number },
    /** A voucher of an issuer nobody named: all of them together are bounded too (an issuer is any room admin: accounts are cheap). */
    open?: { perDay: number },
  ): boolean {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db.prepare("DELETE FROM vouchers WHERE expires_at < ?").run(now - 86_400);
      const r = this.db.prepare("SELECT used FROM vouchers WHERE id = ?").get(id) as
        | { used: number }
        | undefined;
      if (r && r.used >= maxOps) {
        this.db.exec("COMMIT");
        return false;
      }
      if (open) {
        const day = Math.floor(now / 86_400);
        const u = this.db
          .prepare("SELECT used FROM voucher_issuers WHERE issuer = '*' AND day = ?")
          .get(day) as { used: number } | undefined;
        if ((u?.used ?? 0) >= open.perDay) {
          this.db.exec("COMMIT");
          return false;
        }
      }
      if (issuer) {
        // the issuer's whole day, over all its vouchers
        const day = Math.floor(now / 86_400);
        this.db.prepare("DELETE FROM voucher_issuers WHERE day < ?").run(day - 2);
        const u = this.db
          .prepare("SELECT used FROM voucher_issuers WHERE issuer = ? AND day = ?")
          .get(issuer.name, day) as { used: number } | undefined;
        if ((u?.used ?? 0) >= issuer.perDay) {
          this.db.exec("COMMIT");
          return false;
        }
        this.db
          .prepare(
            "INSERT INTO voucher_issuers(issuer, day, used) VALUES(?, ?, 1) ON CONFLICT(issuer, day) DO UPDATE SET used = used + 1",
          )
          .run(issuer.name, day);
      }
      if (open) {
        this.db
          .prepare(
            "INSERT INTO voucher_issuers(issuer, day, used) VALUES('*', ?, 1) ON CONFLICT(issuer, day) DO UPDATE SET used = used + 1",
          )
          .run(Math.floor(now / 86_400));
      }
      if (r) this.db.prepare("UPDATE vouchers SET used = used + 1 WHERE id = ?").run(id);
      else
        this.db
          .prepare("INSERT INTO vouchers(id, used, expires_at) VALUES(?, 1, ?)")
          .run(id, expiresAt);
      this.db.exec("COMMIT");
      return true;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }
  voucherUsed(id: string): number {
    const r = this.db.prepare("SELECT used FROM vouchers WHERE id = ?").get(id) as
      | { used: number }
      | undefined;
    return r?.used ?? 0;
  }

  toldHas(day: number, level: string): boolean {
    return (
      this.db
        .prepare("SELECT 1 AS x FROM alerts_told WHERE day = ? AND level = ?")
        .get(day, level) !== undefined
    );
  }
  toldMark(day: number, level: string): void {
    this.db.prepare("INSERT OR IGNORE INTO alerts_told(day, level) VALUES(?, ?)").run(day, level);
    // only the last few days are of any use
    this.db.prepare("DELETE FROM alerts_told WHERE day < ?").run(day - 7);
  }

  get(id: string): AnchorRow | undefined {
    const r = this.db.prepare("SELECT * FROM anchors WHERE id = ?").get(id) as R | undefined;
    return r && toRow(r);
  }

  /** The row for an idempotency key (room, doc, epoch, manifest hash). */
  find(op: AnchorOp): AnchorRow | undefined {
    const r = this.db
      .prepare(
        "SELECT * FROM anchors WHERE room = ? AND doc = ? AND epoch = ? AND manifest_hash = ?",
      )
      .get(op.roomId, op.docId, op.epoch, op.manifestHash) as R | undefined;
    return r && toRow(r);
  }

  insert(row: AnchorRow): void {
    this.db
      .prepare(
        `INSERT INTO anchors(id, room, doc, epoch, manifest_hash, prev_hash, format_version, member_root, state,
           attempts, next_at, created_at, tx_hash, block, reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      )
      .run(
        row.id,
        row.op.roomId,
        row.op.docId,
        row.op.epoch,
        row.op.manifestHash,
        row.op.prevManifestHash,
        row.op.formatVersion,
        row.op.memberRoot,
        row.state,
        row.attempts,
        row.nextAt,
        row.createdAt,
        row.txHash,
        row.block,
        row.reason,
      );
  }

  /** Oldest queued rows that are due, up to `limit`. */
  due(now: number, limit: number): AnchorRow[] {
    return (
      this.db
        .prepare(
          "SELECT * FROM anchors WHERE state = 'queued' AND next_at <= ? ORDER BY created_at, id LIMIT ?",
        )
        .all(now, limit) as R[]
    ).map(toRow);
  }

  /** Rows that were handed to the chain and not yet seen included (after a crash). */
  submitted(): AnchorRow[] {
    return (
      this.db
        .prepare("SELECT * FROM anchors WHERE state = 'submitted' ORDER BY created_at")
        .all() as R[]
    ).map(toRow);
  }

  spentOn(day: number): number {
    const r = this.db.prepare("SELECT uqor FROM spend WHERE day = ?").get(day) as R | undefined;
    return (r?.uqor as number | undefined) ?? 0;
  }

  /** The newest UTC day with any spend recorded (a clock that jumps back must not reopen a day that is already spent). */
  latestSpendDay(): number {
    const r = this.db.prepare("SELECT MAX(day) AS d FROM spend").get() as R;
    return (r.d as number | null) ?? 0;
  }

  addSpend(day: number, uqor: number): void {
    this.db
      .prepare(
        "INSERT INTO spend(day, uqor) VALUES(?, ?) ON CONFLICT(day) DO UPDATE SET uqor = uqor + excluded.uqor",
      )
      .run(day, Math.max(0, Math.ceil(uqor)));
  }

  queuedCount(): number {
    return (
      this.db
        .prepare("SELECT COUNT(*) AS n FROM anchors WHERE state IN ('queued','submitted')")
        .get() as {
        n: number;
      }
    ).n;
  }

  update(
    id: string,
    patch: Partial<
      Pick<AnchorRow, "state" | "attempts" | "nextAt" | "txHash" | "block" | "reason">
    >,
  ): void {
    const cur = this.get(id);
    if (!cur) return;
    const m = { ...cur, ...patch };
    this.db
      .prepare(
        "UPDATE anchors SET state=?, attempts=?, next_at=?, tx_hash=?, block=?, reason=? WHERE id=?",
      )
      .run(m.state, m.attempts, m.nextAt, m.txHash, m.block, m.reason, id);
  }

  /** Finished rows older than `before` are deleted. */
  purge(before: number): void {
    this.db
      .prepare("DELETE FROM anchors WHERE state IN ('included','failed') AND created_at < ?")
      .run(before);
  }

  /** A cheap read: throws when the database cannot be used (for the readiness probe). */
  ping(): void {
    this.db.prepare("SELECT 1").get();
  }

  close(): void {
    this.db.close();
  }
}
