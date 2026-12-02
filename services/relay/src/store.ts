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
  kind: "download" | "expiring";
  blobId: string;
  at: number;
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
  addNotice(email: string, kind: Notice["kind"], blobId: string, at: number): void {
    this.db
      .prepare("INSERT INTO notices(email, kind, blob_id, at) VALUES(?,?,?,?)")
      .run(email, kind, blobId, at);
  }
  pendingNotices(limit: number): Notice[] {
    return (
      this.db
        .prepare(
          "SELECT id, email, kind, blob_id, at FROM notices WHERE sent_at IS NULL ORDER BY id LIMIT ?",
        )
        .all(limit) as Row[]
    ).map((r) => ({
      id: r.id as number,
      email: r.email as string,
      kind: r.kind as Notice["kind"],
      blobId: r.blob_id as string,
      at: r.at as number,
    }));
  }
  markSent(ids: number[], now: number): void {
    const st = this.db.prepare("UPDATE notices SET sent_at = ? WHERE id = ?");
    for (const id of ids) st.run(now, id);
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
    return Number(this.db.prepare("DELETE FROM directory WHERE expires_at <= ?").run(now).changes);
  }

  /** A cheap read: throws when the database cannot be used (for the readiness probe). */
  ping(): void {
    this.db.prepare("SELECT 1").get();
  }

  close(): void {
    this.db.close();
  }
}
