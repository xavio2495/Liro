// Gateway metadata. Everything the gateway remembers lives behind GatewayStore so a hosted deployment can swap SQLite
// for Postgres. It holds ids, sizes, expiry, counters and HASHES of bearer tokens: never a token, a key or content.
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { BlobClass } from "./storage/types.js";

export type BlobRole = "body" | "envelope" | "roster" | "sidecar" | "request";
export type VerifierKind = "member" | "link" | "request";
export type UploadState = "open" | "completed" | "aborted" | "expired";
/** `expiring`: the sweeper has claimed the blob and is deleting its object; the row ends up `expired`. */
export type BlobState =
  | "pending"
  | "verifying"
  | "ready"
  | "withdrawn"
  | "expiring"
  | "deleted"
  | "expired";

export interface UploadRow {
  id: string;
  capHash: string;
  state: UploadState;
  createdAt: number;
  expiresAt: number;
  roomId: string | null;
  ipKey: string | null;
}

export interface BlobRow {
  blobId: string;
  uploadId: string;
  role: BlobRole;
  size: number;
  sha256: string | null;
  storageKey: string;
  providerUploadId: string | null;
  state: BlobState;
  mode: "single" | "multipart";
  partSize: number;
  partCount: number;
  createdAt: number;
  expiresAt: number | null;
  ttlDays: number;
  blobClass: BlobClass;
  downloadLimit: number | null;
  downloadsUsed: number;
  deleteHash: string;
  /** Row is removed at this time (tombstone retention after expiry or deletion). */
  purgeAt: number | null;
  reminded: boolean;
}

export interface VerifierRow {
  blobId: string;
  kind: VerifierKind;
  id: string;
  hash: string;
}

export type MintResult =
  | {
      ok: true;
      session: string;
      sessionExpiresAt: number;
      counted: boolean;
      remaining: number | null;
    }
  | { ok: false; reason: "limit" };

export interface OutboxEvent {
  seq: number;
  kind: "download" | "expiring" | "expired" | "deleted";
  blobId: string;
  at: number;
}

export interface GatewayStore {
  createUpload(u: UploadRow, blobs: BlobRow[], verifiers: VerifierRow[]): Promise<void>;
  getUpload(id: string): Promise<UploadRow | undefined>;
  setUploadState(id: string, state: UploadState): Promise<void>;
  getBlobsByUpload(uploadId: string): Promise<BlobRow[]>;
  getBlob(blobId: string): Promise<BlobRow | undefined>;
  blobsInState(state: BlobState, limit: number): Promise<BlobRow[]>;
  updateBlob(blobId: string, patch: Partial<Omit<BlobRow, "blobId" | "uploadId">>): Promise<void>;
  /** Compare-and-set: applies the patch only while the row is still in one of `states`. Returns whether it applied. */
  updateBlobIf(
    blobId: string,
    states: BlobState[],
    patch: Partial<Omit<BlobRow, "blobId" | "uploadId">>,
  ): Promise<boolean>;
  /** Compare-and-set: ready|withdrawn with expires_at <= now becomes `expiring`. False if a PATCH got there first. */
  claimExpired(blobId: string, now: number): Promise<boolean>;
  getVerifiers(blobId: string, kind: VerifierKind): Promise<VerifierRow[]>;
  /** Atomic: validates a live session or opens a new one and counts the download against the limit. */
  mintDownload(a: {
    blobId: string;
    verifierHash: string;
    session: string | undefined;
    newSession: string;
    now: number;
    sessionTtl: number;
  }): Promise<MintResult>;
  dueExpired(now: number, limit: number): Promise<BlobRow[]>;
  dueReminders(now: number, lead: number, limit: number): Promise<BlobRow[]>;
  expiredUploads(now: number, limit: number): Promise<UploadRow[]>;
  /** Removes rows whose tombstone retention is over. Returns how many blobs were purged. */
  purge(now: number): Promise<number>;
  addEvent(kind: OutboxEvent["kind"], blobId: string, at: number): Promise<void>;
  pendingEvents(limit: number): Promise<OutboxEvent[]>;
  markDelivered(seqs: number[], at: number): Promise<void>;
  totalReadyBytes(): Promise<number>;
  close(): void;
}

// ---- SQLite implementation ------------------------------------------------------------------------------------------

const MIGRATIONS: string[] = [
  `
  CREATE TABLE uploads(
    id TEXT PRIMARY KEY, cap_hash TEXT NOT NULL, state TEXT NOT NULL,
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, room_id TEXT, ip_key TEXT);
  CREATE INDEX uploads_expiry ON uploads(state, expires_at);
  CREATE TABLE blobs(
    blob_id TEXT PRIMARY KEY, upload_id TEXT NOT NULL REFERENCES uploads(id), role TEXT NOT NULL,
    size INTEGER NOT NULL, sha256 TEXT, storage_key TEXT NOT NULL, provider_upload_id TEXT,
    state TEXT NOT NULL, mode TEXT NOT NULL, part_size INTEGER NOT NULL, part_count INTEGER NOT NULL,
    created_at INTEGER NOT NULL, expires_at INTEGER, ttl_days INTEGER NOT NULL, blob_class TEXT NOT NULL,
    download_limit INTEGER, downloads_used INTEGER NOT NULL DEFAULT 0, delete_hash TEXT NOT NULL,
    purge_at INTEGER, reminded INTEGER NOT NULL DEFAULT 0);
  CREATE INDEX blobs_expiry ON blobs(state, expires_at);
  CREATE INDEX blobs_upload ON blobs(upload_id);
  CREATE INDEX blobs_purge ON blobs(purge_at);
  CREATE TABLE verifiers(
    blob_id TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, hash TEXT NOT NULL,
    PRIMARY KEY(blob_id, kind, id));
  CREATE TABLE sessions(
    id TEXT PRIMARY KEY, blob_id TEXT NOT NULL, verifier_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
  CREATE INDEX sessions_lookup ON sessions(blob_id, verifier_hash);
  CREATE TABLE events_outbox(
    seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, blob_id TEXT NOT NULL,
    at INTEGER NOT NULL, delivered_at INTEGER);
  CREATE INDEX outbox_pending ON events_outbox(delivered_at);
  `,
];

type Row = Record<string, unknown>;

const BLOB_COLS: Record<keyof BlobRow, string> = {
  blobId: "blob_id",
  uploadId: "upload_id",
  role: "role",
  size: "size",
  sha256: "sha256",
  storageKey: "storage_key",
  providerUploadId: "provider_upload_id",
  state: "state",
  mode: "mode",
  partSize: "part_size",
  partCount: "part_count",
  createdAt: "created_at",
  expiresAt: "expires_at",
  ttlDays: "ttl_days",
  blobClass: "blob_class",
  downloadLimit: "download_limit",
  downloadsUsed: "downloads_used",
  deleteHash: "delete_hash",
  purgeAt: "purge_at",
  reminded: "reminded",
};

const toBlob = (r: Row): BlobRow => ({
  blobId: r.blob_id as string,
  uploadId: r.upload_id as string,
  role: r.role as BlobRole,
  size: r.size as number,
  sha256: (r.sha256 as string | null) ?? null,
  storageKey: r.storage_key as string,
  providerUploadId: (r.provider_upload_id as string | null) ?? null,
  state: r.state as BlobState,
  mode: r.mode as "single" | "multipart",
  partSize: r.part_size as number,
  partCount: r.part_count as number,
  createdAt: r.created_at as number,
  expiresAt: (r.expires_at as number | null) ?? null,
  ttlDays: r.ttl_days as number,
  blobClass: r.blob_class as BlobClass,
  downloadLimit: (r.download_limit as number | null) ?? null,
  downloadsUsed: r.downloads_used as number,
  deleteHash: r.delete_hash as string,
  purgeAt: (r.purge_at as number | null) ?? null,
  reminded: r.reminded === 1,
});

const toUpload = (r: Row): UploadRow => ({
  id: r.id as string,
  capHash: r.cap_hash as string,
  state: r.state as UploadState,
  createdAt: r.created_at as number,
  expiresAt: r.expires_at as number,
  roomId: (r.room_id as string | null) ?? null,
  ipKey: (r.ip_key as string | null) ?? null,
});

export class SqliteStore implements GatewayStore {
  private readonly db: DatabaseSync;

  /** `path` may be ":memory:". One writer process per file. */
  constructor(path: string) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path);
    this.db.exec(
      "PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL;",
    );
    this.migrate();
  }

  private migrate(): void {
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

  private tx<T>(fn: () => T): T {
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

  private insertBlob(b: BlobRow): void {
    this.db
      .prepare(
        `INSERT INTO blobs(blob_id, upload_id, role, size, sha256, storage_key, provider_upload_id, state, mode, part_size,
           part_count, created_at, expires_at, ttl_days, blob_class, download_limit, downloads_used, delete_hash, purge_at, reminded)
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      )
      .run(
        b.blobId,
        b.uploadId,
        b.role,
        b.size,
        b.sha256,
        b.storageKey,
        b.providerUploadId,
        b.state,
        b.mode,
        b.partSize,
        b.partCount,
        b.createdAt,
        b.expiresAt,
        b.ttlDays,
        b.blobClass,
        b.downloadLimit,
        b.downloadsUsed,
        b.deleteHash,
        b.purgeAt,
        b.reminded ? 1 : 0,
      );
  }

  async createUpload(u: UploadRow, blobs: BlobRow[], verifiers: VerifierRow[]): Promise<void> {
    this.tx(() => {
      this.db
        .prepare(
          "INSERT INTO uploads(id, cap_hash, state, created_at, expires_at, room_id, ip_key) VALUES(?,?,?,?,?,?,?)",
        )
        .run(u.id, u.capHash, u.state, u.createdAt, u.expiresAt, u.roomId, u.ipKey);
      for (const b of blobs) this.insertBlob(b);
      const ins = this.db.prepare("INSERT INTO verifiers(blob_id, kind, id, hash) VALUES(?,?,?,?)");
      for (const v of verifiers) ins.run(v.blobId, v.kind, v.id, v.hash);
    });
  }

  async getUpload(id: string): Promise<UploadRow | undefined> {
    const r = this.db.prepare("SELECT * FROM uploads WHERE id = ?").get(id) as Row | undefined;
    return r ? toUpload(r) : undefined;
  }

  async setUploadState(id: string, state: UploadState): Promise<void> {
    this.db.prepare("UPDATE uploads SET state = ? WHERE id = ?").run(state, id);
  }

  async getBlobsByUpload(uploadId: string): Promise<BlobRow[]> {
    return (
      this.db
        .prepare("SELECT * FROM blobs WHERE upload_id = ? ORDER BY created_at, blob_id")
        .all(uploadId) as Row[]
    ).map(toBlob);
  }

  async getBlob(blobId: string): Promise<BlobRow | undefined> {
    const r = this.db.prepare("SELECT * FROM blobs WHERE blob_id = ?").get(blobId) as
      | Row
      | undefined;
    return r ? toBlob(r) : undefined;
  }

  async blobsInState(state: BlobState, limit: number): Promise<BlobRow[]> {
    return (
      this.db
        .prepare("SELECT * FROM blobs WHERE state = ? ORDER BY created_at LIMIT ?")
        .all(state, limit) as Row[]
    ).map(toBlob);
  }

  private setClause(patch: Partial<Omit<BlobRow, "blobId" | "uploadId">>): {
    sets: string;
    vals: (string | number | null)[];
  } {
    const keys = Object.keys(patch) as (keyof BlobRow)[];
    const sets = keys.map((k) => `${BLOB_COLS[k]} = ?`).join(", ");
    const vals = keys.map((k) => {
      const v = patch[k as keyof typeof patch];
      return typeof v === "boolean" ? (v ? 1 : 0) : (v ?? null);
    });
    return { sets, vals: vals as (string | number | null)[] };
  }

  async updateBlob(
    blobId: string,
    patch: Partial<Omit<BlobRow, "blobId" | "uploadId">>,
  ): Promise<void> {
    if (Object.keys(patch).length === 0) return;
    const { sets, vals } = this.setClause(patch);
    this.db.prepare(`UPDATE blobs SET ${sets} WHERE blob_id = ?`).run(...vals, blobId);
  }

  async updateBlobIf(
    blobId: string,
    states: BlobState[],
    patch: Partial<Omit<BlobRow, "blobId" | "uploadId">>,
  ): Promise<boolean> {
    if (Object.keys(patch).length === 0) return true;
    const { sets, vals } = this.setClause(patch);
    const marks = states.map(() => "?").join(", ");
    const r = this.db
      .prepare(`UPDATE blobs SET ${sets} WHERE blob_id = ? AND state IN (${marks})`)
      .run(...vals, blobId, ...states);
    return Number(r.changes) > 0;
  }

  async claimExpired(blobId: string, now: number): Promise<boolean> {
    const r = this.db
      .prepare(
        "UPDATE blobs SET state = 'expiring' WHERE blob_id = ? AND state IN ('ready','withdrawn') AND expires_at IS NOT NULL AND expires_at <= ?",
      )
      .run(blobId, now);
    return Number(r.changes) > 0;
  }

  async getVerifiers(blobId: string, kind: VerifierKind): Promise<VerifierRow[]> {
    return (
      this.db
        .prepare("SELECT * FROM verifiers WHERE blob_id = ? AND kind = ?")
        .all(blobId, kind) as Row[]
    ).map((r) => ({
      blobId: r.blob_id as string,
      kind: r.kind as VerifierKind,
      id: r.id as string,
      hash: r.hash as string,
    }));
  }

  async mintDownload(a: {
    blobId: string;
    verifierHash: string;
    session: string | undefined;
    newSession: string;
    now: number;
    sessionTtl: number;
  }): Promise<MintResult> {
    return this.tx(() => {
      const blob = this.db
        .prepare("SELECT download_limit, downloads_used, expires_at FROM blobs WHERE blob_id = ?")
        .get(a.blobId) as Row;
      const limit = (blob.download_limit as number | null) ?? null;
      const used = blob.downloads_used as number;
      if (a.session) {
        const s = this.db
          .prepare(
            "SELECT id, expires_at FROM sessions WHERE id = ? AND blob_id = ? AND verifier_hash = ? AND expires_at > ?",
          )
          .get(a.session, a.blobId, a.verifierHash, a.now) as Row | undefined;
        if (s) {
          return {
            ok: true,
            session: s.id as string,
            sessionExpiresAt: s.expires_at as number,
            counted: false,
            remaining: limit === null ? null : Math.max(0, limit - used),
          } as const;
        }
      }
      if (limit !== null && used >= limit) return { ok: false, reason: "limit" } as const;
      const blobExp = (blob.expires_at as number | null) ?? Number.MAX_SAFE_INTEGER;
      const exp = Math.min(a.now + a.sessionTtl, blobExp);
      this.db
        .prepare(
          "INSERT INTO sessions(id, blob_id, verifier_hash, created_at, expires_at) VALUES(?,?,?,?,?)",
        )
        .run(a.newSession, a.blobId, a.verifierHash, a.now, exp);
      this.db
        .prepare("UPDATE blobs SET downloads_used = downloads_used + 1 WHERE blob_id = ?")
        .run(a.blobId);
      return {
        ok: true,
        session: a.newSession,
        sessionExpiresAt: exp,
        counted: true,
        remaining: limit === null ? null : limit - used - 1,
      } as const;
    });
  }

  async dueExpired(now: number, limit: number): Promise<BlobRow[]> {
    return (
      this.db
        .prepare(
          "SELECT * FROM blobs WHERE state IN ('ready','withdrawn','expiring') AND expires_at IS NOT NULL AND expires_at <= ? LIMIT ?",
        )
        .all(now, limit) as Row[]
    ).map(toBlob);
  }

  async dueReminders(now: number, lead: number, limit: number): Promise<BlobRow[]> {
    return (
      this.db
        .prepare(
          "SELECT * FROM blobs WHERE state = 'ready' AND reminded = 0 AND expires_at IS NOT NULL AND expires_at > ? AND expires_at <= ? LIMIT ?",
        )
        .all(now, now + lead, limit) as Row[]
    ).map(toBlob);
  }

  async expiredUploads(now: number, limit: number): Promise<UploadRow[]> {
    return (
      this.db
        .prepare("SELECT * FROM uploads WHERE state = 'open' AND expires_at <= ? LIMIT ?")
        .all(now, limit) as Row[]
    ).map(toUpload);
  }

  async purge(now: number): Promise<number> {
    return this.tx(() => {
      const ids = (
        this.db
          .prepare("SELECT blob_id FROM blobs WHERE purge_at IS NOT NULL AND purge_at <= ?")
          .all(now) as Row[]
      ).map((r) => r.blob_id as string);
      for (const id of ids) {
        this.db.prepare("DELETE FROM verifiers WHERE blob_id = ?").run(id);
        this.db.prepare("DELETE FROM sessions WHERE blob_id = ?").run(id);
        this.db.prepare("DELETE FROM blobs WHERE blob_id = ?").run(id);
      }
      this.db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(now);
      this.db
        .prepare("DELETE FROM events_outbox WHERE delivered_at IS NOT NULL AND delivered_at <= ?")
        .run(now - 7 * 86_400);
      this.db
        .prepare(
          "DELETE FROM uploads WHERE state != 'open' AND expires_at <= ? AND NOT EXISTS (SELECT 1 FROM blobs WHERE blobs.upload_id = uploads.id)",
        )
        .run(now);
      return ids.length;
    });
  }

  async addEvent(kind: OutboxEvent["kind"], blobId: string, at: number): Promise<void> {
    this.db
      .prepare("INSERT INTO events_outbox(kind, blob_id, at) VALUES(?,?,?)")
      .run(kind, blobId, at);
  }

  async pendingEvents(limit: number): Promise<OutboxEvent[]> {
    return (
      this.db
        .prepare(
          "SELECT seq, kind, blob_id, at FROM events_outbox WHERE delivered_at IS NULL ORDER BY seq LIMIT ?",
        )
        .all(limit) as Row[]
    ).map((r) => ({
      seq: r.seq as number,
      kind: r.kind as OutboxEvent["kind"],
      blobId: r.blob_id as string,
      at: r.at as number,
    }));
  }

  async markDelivered(seqs: number[], at: number): Promise<void> {
    this.tx(() => {
      const st = this.db.prepare("UPDATE events_outbox SET delivered_at = ? WHERE seq = ?");
      for (const s of seqs) st.run(at, s);
    });
  }

  async totalReadyBytes(): Promise<number> {
    const r = this.db
      .prepare(
        "SELECT COALESCE(SUM(size), 0) AS n FROM blobs WHERE state IN ('ready','pending','withdrawn')",
      )
      .get() as { n: number };
    return r.n;
  }

  close(): void {
    this.db.close();
  }
}
