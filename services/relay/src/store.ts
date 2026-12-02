// Relay metadata in SQLite (one process, one writer). It holds hashes of codes and tokens, the verified sender address
// (needed to write to them), watches by blob id, and notices waiting to be mailed. No message bodies, no keys.
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface Sender {
  email: string;
}
export interface Notice {
  id: number;
  email: string;
  kind: "download" | "expiring" | "withdrawn" | "restored";
  blobId: string;
  at: number;
  /** For withdrawn and restored: the kind of report. */
  detail: string | null;
}

export interface AuditRow {
  seq: number;
  at: number;
  action: "withdraw" | "restore";
  docId: string;
  kind: string;
  operator: string;
  prev: string;
  hash: string;
}

const MIGRATIONS = [
  `
  CREATE TABLE codes(email_hash TEXT PRIMARY KEY, mac TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE senders(token_hash TEXT PRIMARY KEY, email TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
  CREATE INDEX senders_expiry ON senders(expires_at);
  CREATE TABLE watches(
    blob_id TEXT NOT NULL, token_hash TEXT NOT NULL, email TEXT NOT NULL, watch_hash TEXT NOT NULL,
    want_download INTEGER NOT NULL, want_expiring INTEGER NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY(blob_id, token_hash));
  CREATE TABLE seen_events(gateway_id TEXT NOT NULL, seq INTEGER NOT NULL, at INTEGER NOT NULL, PRIMARY KEY(gateway_id, seq));
  CREATE TABLE notices(
    id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, kind TEXT NOT NULL, blob_id TEXT NOT NULL,
    at INTEGER NOT NULL, sent_at INTEGER);
  CREATE INDEX notices_pending ON notices(sent_at, email, kind);
  CREATE TABLE last_mail(email TEXT NOT NULL, kind TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY(email, kind));
  `,
  `
  CREATE TABLE directory(
    addr TEXT PRIMARY KEY, card TEXT NOT NULL, device_list TEXT, rotation_certs TEXT NOT NULL,
    seq INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
  CREATE INDEX directory_expiry ON directory(expires_at);
  `,
  // abuse reports (counts only), documents the operator took down, and the tamper-evident audit log of those actions
  `
  ALTER TABLE notices ADD COLUMN detail TEXT;
  CREATE TABLE email_index(email_hash TEXT PRIMARY KEY, addr TEXT NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
  CREATE INDEX email_index_expiry ON email_index(expires_at);
  CREATE TABLE abuse_reports(doc_id TEXT NOT NULL, kind TEXT NOT NULL, day INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(doc_id, kind, day));
  CREATE TABLE blocked_docs(doc_id TEXT PRIMARY KEY, kind TEXT NOT NULL, at INTEGER NOT NULL);
  CREATE TABLE audit(
    seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, action TEXT NOT NULL, doc_id TEXT NOT NULL,
    kind TEXT NOT NULL, operator TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
  CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
  CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
  `,
  // the mailbox a listing belongs to, so an opt-out removes it under every spelling (+tags, gmail dots)
  `
  ALTER TABLE email_index ADD COLUMN box TEXT;
  CREATE INDEX email_index_box ON email_index(box);
  `,
  // the paid-access request mailbox: sealed bytes filed under a hash of the payee, and the signed requests already used
  `
  CREATE TABLE pay_requests(
    box TEXT NOT NULL, order_id TEXT NOT NULL, item_id TEXT NOT NULL, sealed BLOB NOT NULL,
    at INTEGER NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(box, order_id, item_id));
  CREATE INDEX pay_requests_expiry ON pay_requests(expires_at);
  CREATE TABLE pay_nonces(box TEXT NOT NULL, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(box, nonce));
  CREATE INDEX pay_nonces_expiry ON pay_nonces(expires_at);
  `,
];

export interface DirectoryRow {
  addr: string;
  card: string;
  deviceList: string | null;
  rotationCerts: string[];
  seq: number;
  updatedAt: number;
  expiresAt: number;
}

type Row = Record<string, unknown>;

export class RelayStore {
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

  // ---- verification codes ----
  putCode(emailHash: string, mac: string, expiresAt: number): void {
    this.db
      .prepare(
        "INSERT OR REPLACE INTO codes(email_hash, mac, expires_at, attempts) VALUES(?,?,?,0)",
      )
      .run(emailHash, mac, expiresAt);
  }
  getCode(emailHash: string): { mac: string; expiresAt: number; attempts: number } | undefined {
    const r = this.db.prepare("SELECT * FROM codes WHERE email_hash = ?").get(emailHash) as
      | Row
      | undefined;
    return r
      ? { mac: r.mac as string, expiresAt: r.expires_at as number, attempts: r.attempts as number }
      : undefined;
  }
  bumpCode(emailHash: string): void {
    this.db.prepare("UPDATE codes SET attempts = attempts + 1 WHERE email_hash = ?").run(emailHash);
  }
  deleteCode(emailHash: string): void {
    this.db.prepare("DELETE FROM codes WHERE email_hash = ?").run(emailHash);
  }

  // ---- senders ----
  putSender(tokenHash: string, email: string, now: number, expiresAt: number): void {
    this.db
      .prepare("INSERT INTO senders(token_hash, email, created_at, expires_at) VALUES(?,?,?,?)")
      .run(tokenHash, email, now, expiresAt);
  }
  getSender(tokenHash: string, now: number): Sender | undefined {
    const r = this.db
      .prepare("SELECT email FROM senders WHERE token_hash = ? AND expires_at > ?")
      .get(tokenHash, now) as Row | undefined;
    return r ? { email: r.email as string } : undefined;
  }

  // ---- watches ----
  putWatch(
    blobId: string,
    tokenHash: string,
    email: string,
    watchHash: string,
    download: boolean,
    expiring: boolean,
    now: number,
  ): void {
    this.db
      .prepare(
        "INSERT OR REPLACE INTO watches(blob_id, token_hash, email, watch_hash, want_download, want_expiring, created_at) VALUES(?,?,?,?,?,?,?)",
      )
      .run(blobId, tokenHash, email, watchHash, download ? 1 : 0, expiring ? 1 : 0, now);
  }
  /** Only watchers who presented the blob's own watch token (its hash equals the one the gateway registered). */
  watchersOf(
    blobId: string,
    watchHash: string,
  ): { email: string; download: boolean; expiring: boolean }[] {
    return (
      this.db
        .prepare(
          "SELECT email, want_download, want_expiring FROM watches WHERE blob_id = ? AND watch_hash = ?",
        )
        .all(blobId, watchHash) as Row[]
    ).map((r) => ({
      email: r.email as string,
      download: r.want_download === 1,
      expiring: r.want_expiring === 1,
    }));
  }

  // ---- events and notices ----
  /** Records a gateway event sequence number; false when it was already seen (the gateway delivers at least once). */
  markSeen(gatewayId: string, seq: number, now: number): boolean {
    const r = this.db
      .prepare("INSERT OR IGNORE INTO seen_events(gateway_id, seq, at) VALUES(?,?,?)")
      .run(gatewayId, seq, now);
    return Number(r.changes) > 0;
  }
  addNotice(
    email: string,
    kind: Notice["kind"],
    blobId: string,
    at: number,
    detail?: string,
  ): void {
    this.db
      .prepare("INSERT INTO notices(email, kind, blob_id, at, detail) VALUES(?,?,?,?,?)")
      .run(email, kind, blobId, at, detail ?? null);
  }
  pendingNotices(limit: number): Notice[] {
    return (
      this.db
        .prepare(
          "SELECT id, email, kind, blob_id, at, detail FROM notices WHERE sent_at IS NULL ORDER BY id LIMIT ?",
        )
        .all(limit) as Row[]
    ).map((r) => ({
      id: r.id as number,
      email: r.email as string,
      kind: r.kind as Notice["kind"],
      blobId: r.blob_id as string,
      at: r.at as number,
      detail: (r.detail as string | null) ?? null,
    }));
  }
  markSent(ids: number[], now: number): void {
    const st = this.db.prepare("UPDATE notices SET sent_at = ? WHERE id = ?");
    for (const id of ids) st.run(now, id);
  }
  // ---- abuse reports, takedowns, audit ----
  /** Counts a report (never who sent it): per document, kind and UTC day. */
  reportAbuse(docId: string, kind: string, day: number): void {
    this.db
      .prepare(
        "INSERT INTO abuse_reports(doc_id, kind, day, n) VALUES(?,?,?,1) ON CONFLICT(doc_id, kind, day) DO UPDATE SET n = n + 1",
      )
      .run(docId, kind, day);
  }
  /** The documents with the most reports in the last days: where the operator looks first. */
  topReported(sinceDay: number, limit: number): { docId: string; kind: string; n: number }[] {
    return (
      this.db
        .prepare(
          "SELECT doc_id, kind, SUM(n) AS n FROM abuse_reports WHERE day >= ? GROUP BY doc_id, kind ORDER BY n DESC LIMIT ?",
        )
        .all(sinceDay, limit) as Row[]
    ).map((r) => ({ docId: r.doc_id as string, kind: r.kind as string, n: r.n as number }));
  }
  blockDoc(docId: string, kind: string, at: number): void {
    this.db
      .prepare("INSERT OR REPLACE INTO blocked_docs(doc_id, kind, at) VALUES(?,?,?)")
      .run(docId, kind, at);
  }
  unblockDoc(docId: string): void {
    this.db.prepare("DELETE FROM blocked_docs WHERE doc_id = ?").run(docId);
  }
  blockedKind(docId: string): string | undefined {
    const r = this.db.prepare("SELECT kind FROM blocked_docs WHERE doc_id = ?").get(docId) as
      | Row
      | undefined;
    return r?.kind as string | undefined;
  }
  isBlocked(docId: string): boolean {
    return (
      this.db.prepare("SELECT 1 AS x FROM blocked_docs WHERE doc_id = ?").get(docId) !== undefined
    );
  }
  /** Appends one line, only if its `prev` is the hash of the last line now: two commands at once cannot fork the chain. */
  auditAppend(r: Omit<AuditRow, "seq">): AuditRow {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const last = this.db.prepare("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").get() as
        | Row
        | undefined;
      if (((last?.hash as string | undefined) ?? "0".repeat(64)) !== r.prev) {
        throw new Error("the audit log has moved on: read its head again");
      }
      const res = this.db
        .prepare(
          "INSERT INTO audit(at, action, doc_id, kind, operator, prev, hash) VALUES(?,?,?,?,?,?,?)",
        )
        .run(r.at, r.action, r.docId, r.kind, r.operator, r.prev, r.hash);
      this.db.exec("COMMIT");
      return { ...r, seq: Number(res.lastInsertRowid) };
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }
  auditLast(): AuditRow | undefined {
    const r = this.db.prepare("SELECT * FROM audit ORDER BY seq DESC LIMIT 1").get() as
      | Row
      | undefined;
    return r && toAudit(r);
  }
  auditAll(): AuditRow[] {
    return (this.db.prepare("SELECT * FROM audit ORDER BY seq").all() as Row[]).map(toAudit);
  }

  lastMail(email: string, kind: string): number {
    const r = this.db
      .prepare("SELECT at FROM last_mail WHERE email = ? AND kind = ?")
      .get(email, kind) as Row | undefined;
    return r ? (r.at as number) : 0;
  }
  setLastMail(email: string, kind: string, at: number): void {
    this.db
      .prepare("INSERT OR REPLACE INTO last_mail(email, kind, at) VALUES(?,?,?)")
      .run(email, kind, at);
  }

  /** Forgets expired codes and tokens, old sequence numbers and sent notices. */
  purge(now: number): void {
    this.db.prepare("DELETE FROM codes WHERE expires_at <= ?").run(now);
    this.db.prepare("DELETE FROM senders WHERE expires_at <= ?").run(now);
    this.db.prepare("DELETE FROM seen_events WHERE at <= ?").run(now - 7 * 86_400);
    this.db
      .prepare("DELETE FROM notices WHERE sent_at IS NOT NULL AND sent_at <= ?")
      .run(now - 7 * 86_400);
    this.db.prepare("DELETE FROM notices WHERE sent_at IS NULL AND at <= ?").run(now - 30 * 86_400);
    this.db.prepare("DELETE FROM watches WHERE created_at <= ?").run(now - 400 * 86_400);
  }

  directoryGet(addr: string): DirectoryRow | undefined {
    const r = this.db.prepare("SELECT * FROM directory WHERE addr = ?").get(addr) as
      | Row
      | undefined;
    return r
      ? {
          addr: r.addr as string,
          card: r.card as string,
          deviceList: (r.device_list as string | null) ?? null,
          rotationCerts: JSON.parse(r.rotation_certs as string) as string[],
          seq: r.seq as number,
          updatedAt: r.updated_at as number,
          expiresAt: r.expires_at as number,
        }
      : undefined;
  }
  directoryPut(e: DirectoryRow): void {
    this.db
      .prepare(
        `INSERT INTO directory(addr, card, device_list, rotation_certs, seq, updated_at, expires_at) VALUES(?,?,?,?,?,?,?)
         ON CONFLICT(addr) DO UPDATE SET card = excluded.card, device_list = excluded.device_list,
           rotation_certs = excluded.rotation_certs, seq = excluded.seq, updated_at = excluded.updated_at,
           expires_at = excluded.expires_at`,
      )
      .run(
        e.addr,
        e.card,
        e.deviceList,
        JSON.stringify(e.rotationCerts),
        e.seq,
        e.updatedAt,
        e.expiresAt,
      );
  }
  directoryCount(): number {
    return (this.db.prepare("SELECT COUNT(*) AS n FROM directory").get() as { n: number }).n;
  }
  directoryPurge(now: number): number {
    this.db.prepare("DELETE FROM email_index WHERE expires_at <= ?").run(now);
    return Number(this.db.prepare("DELETE FROM directory WHERE expires_at <= ?").run(now).changes);
  }

  // ---- the opt-in email index (only a keyed hash of the email, never the address of the mailbox) ----
  emailIndexPut(
    emailHash: string,
    addr: string,
    now: number,
    expiresAt: number,
    box: string,
  ): void {
    this.db
      .prepare(
        "INSERT OR REPLACE INTO email_index(email_hash, addr, updated_at, expires_at, box) VALUES(?,?,?,?,?)",
      )
      .run(emailHash, addr, now, expiresAt, box);
  }
  emailIndexGet(emailHash: string): { addr: string; expiresAt: number } | undefined {
    const r = this.db
      .prepare("SELECT addr, expires_at FROM email_index WHERE email_hash = ?")
      .get(emailHash) as Row | undefined;
    return r ? { addr: r.addr as string, expiresAt: r.expires_at as number } : undefined;
  }
  /** Removes every listing of one mailbox (whatever its spelling) and the one with this exact hash. */
  emailIndexDelete(emailHash: string, box: string): number {
    return Number(
      this.db.prepare("DELETE FROM email_index WHERE email_hash = ? OR box = ?").run(emailHash, box)
        .changes,
    );
  }
  emailIndexCount(): number {
    return (this.db.prepare("SELECT COUNT(*) AS n FROM email_index").get() as { n: number }).n;
  }

  // ---- paid-access request mailbox ----
  /** The expiry of an item that is already held, or undefined. */
  payGet(box: string, orderId: string, itemId: string): number | undefined {
    const r = this.db
      .prepare("SELECT expires_at FROM pay_requests WHERE box = ? AND order_id = ? AND item_id = ?")
      .get(box, orderId, itemId) as Row | undefined;
    return r?.expires_at as number | undefined;
  }
  payPut(
    box: string,
    orderId: string,
    itemId: string,
    sealed: Uint8Array,
    at: number,
    expiresAt: number,
  ): void {
    this.db
      .prepare(
        "INSERT INTO pay_requests(box, order_id, item_id, sealed, at, expires_at) VALUES(?,?,?,?,?,?)",
      )
      .run(box, orderId, itemId, sealed, at, expiresAt);
  }
  payOrderCount(box: string, orderId: string): number {
    return (
      this.db
        .prepare("SELECT COUNT(*) AS n FROM pay_requests WHERE box = ? AND order_id = ?")
        .get(box, orderId) as { n: number }
    ).n;
  }
  payBoxSize(box: string): { items: number; bytes: number } {
    return this.db
      .prepare(
        "SELECT COUNT(*) AS items, COALESCE(SUM(LENGTH(sealed)), 0) AS bytes FROM pay_requests WHERE box = ?",
      )
      .get(box) as { items: number; bytes: number };
  }
  payTotalBytes(): number {
    return (
      this.db.prepare("SELECT COALESCE(SUM(LENGTH(sealed)), 0) AS n FROM pay_requests").get() as {
        n: number;
      }
    ).n;
  }
  /** Oldest first. */
  payList(
    box: string,
    limit: number,
  ): { orderId: string; itemId: string; sealed: Uint8Array; at: number }[] {
    return (
      this.db
        .prepare(
          "SELECT order_id, item_id, sealed, at FROM pay_requests WHERE box = ? ORDER BY at, rowid LIMIT ?",
        )
        .all(box, limit) as Row[]
    ).map((r) => ({
      orderId: r.order_id as string,
      itemId: r.item_id as string,
      sealed: r.sealed as Uint8Array,
      at: r.at as number,
    }));
  }
  /** Deletes the item(s) with these bytes in a box, or only the one filed under `orderId`. Returns how many went. */
  payDelete(box: string, itemId: string, orderId?: string): number {
    const r =
      orderId === undefined
        ? this.db.prepare("DELETE FROM pay_requests WHERE box = ? AND item_id = ?").run(box, itemId)
        : this.db
            .prepare("DELETE FROM pay_requests WHERE box = ? AND item_id = ? AND order_id = ?")
            .run(box, itemId, orderId);
    return Number(r.changes);
  }
  /**
   * True the first time a (box, nonce) is seen within its lifetime. Kept on disk, so a restart does not forget it. A row is
   * dropped only AFTER its last second: a request signed 5 minutes ahead is still in range exactly 600 s after its first use.
   */
  payClaimNonce(box: string, nonce: string, now: number, expiresAt: number): boolean {
    this.db.prepare("DELETE FROM pay_nonces WHERE expires_at < ?").run(now);
    return (
      Number(
        this.db
          .prepare("INSERT OR IGNORE INTO pay_nonces(box, nonce, expires_at) VALUES(?,?,?)")
          .run(box, nonce, expiresAt).changes,
      ) === 1
    );
  }
  payReleaseNonce(box: string, nonce: string): void {
    this.db.prepare("DELETE FROM pay_nonces WHERE box = ? AND nonce = ?").run(box, nonce);
  }
  payPurge(now: number): void {
    this.db.prepare("DELETE FROM pay_requests WHERE expires_at <= ?").run(now);
  }

  /** A cheap read: throws when the database cannot be used (for the readiness probe). */
  ping(): void {
    this.db.prepare("SELECT 1").get();
  }

  close(): void {
    this.db.close();
  }
}

const toAudit = (r: Row): AuditRow => ({
  seq: r.seq as number,
  at: r.at as number,
  action: r.action as AuditRow["action"],
  docId: r.doc_id as string,
  kind: r.kind as string,
  operator: r.operator as string,
  prev: r.prev as string,
  hash: r.hash as string,
});
