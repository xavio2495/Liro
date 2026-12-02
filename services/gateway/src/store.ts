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
  /** SHA-256 of the sender's watch token (who may ask the relay for notices about this blob); null when none was registered. */
  watchHash: string | null;
  /** Row is removed at this time (tombstone retention after expiry or deletion). */
  purgeAt: number | null;
  reminded: boolean;
  /** Set while the operator holds the blob: the kind of report. The owner stopping the link clears it (that stop is theirs, not ours to undo). */
  takedown?: string | null;
}

export interface DocRow {
  docId: string;
  epoch: number;
  manifestHash: string;
  uploadId: string;
  roomId: string;
  envelopeBlob: string;
  rosterBlob: string | null;
  bodyBlob: string;
  sidecars: string[];
  sizePadded: number;
  state: "unanchored" | "anchored";
  createdAt: number;
  /** An unanchored registration is dropped at this time. */
  expiresAt: number;
  checkedAt: number;
  /** Set when the operator took the document down: the kind of report. */
  takedown?: string | null;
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
  kind: "download" | "expiring" | "expired" | "deleted" | "withdrawn" | "restored";
  blobId: string;
  at: number;
  /** For `withdrawn` and `restored`: the kind of report (never who reported). */
  detail?: string | null;
  /** The blob's watch verifier (a hash), so the relay can tell a real owner's watch from a stranger's. */
  watch: string | null;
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
  /** Bytes held in a lifecycle class (pending, ready or withdrawn): the capacity pools. */
  totalBytes(blobClass: BlobClass): Promise<number>;
  countOpenUploads(ipTag: string): Promise<number>;
  /** Bytes declared by blobs of this client's open uploads that are not finished. */
  pendingBytes(ipTag: string): Promise<number>;
  /** Candidates are keyed by (docId, epoch, manifestHash, uploadId). `full` when the per-docId cap is reached. */
  insertDoc(row: DocRow, maxCandidates: number): Promise<"created" | "exists" | "full">;
  getDocRows(docId: string): Promise<DocRow[]>;
  /** Anchored registrations that name this blob (as envelope, roster, body or sidecar). */
  getAnchoredDocsForBlob(blobId: string): Promise<DocRow[]>;
  /** Whether a download session of this blob and token is still alive (a re-sign inside it opens nothing new). */
  /** Counts `bytes` against a voucher, atomically: false when it has paid for `maxBytes` already. */
  takeVoucherBytes(
    id: string,
    maxBytes: number,
    expiresAt: number,
    bytes: number,
    now: number,
    issuer?: { name: string; bytesPerDay: number },
    /** Vouchers of issuers nobody named: all of them together are bounded too (accounts and rooms are cheap to make). */
    open?: { bytesPerDay: number },
  ): Promise<boolean>;
  /** Takes a document down: its blobs become `withdrawn` (nothing is deleted) and its registrations are hidden. */
  takedownDoc(docId: string, kind: string, now: number): Promise<{ blobs: number; docs: number }>;
  /** Lifts a takedown (blobs that have not expired since become `ready` again). */
  restoreDoc(docId: string, now: number): Promise<{ blobs: number; docs: number }>;
  hasLiveSession(
    blobId: string,
    verifierHash: string,
    session: string,
    now: number,
  ): Promise<boolean>;
  liveUnanchoredDocs(now: number, limit: number): Promise<DocRow[]>;
  markDocChecked(row: DocRow, now: number): Promise<void>;
  /**
   * Anchors one candidate and removes the other UNANCHORED rows for the same (docId, epoch). An epoch that already has
   * an anchored row is never touched: the late candidate is dropped (`superseded`), and a candidate that no longer
   * exists is `gone`. Only `anchored` means this call changed a row.
   */
  anchorDoc(row: DocRow): Promise<"anchored" | "superseded" | "gone">;
  deleteDoc(row: DocRow): Promise<void>;
  purgeDocs(now: number): Promise<number>;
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
  `
  CREATE TABLE docs(
    doc_id TEXT NOT NULL, epoch INTEGER NOT NULL, manifest_hash TEXT NOT NULL, upload_id TEXT NOT NULL,
    room_id TEXT NOT NULL, envelope_blob TEXT NOT NULL, roster_blob TEXT, body_blob TEXT NOT NULL,
    sidecars TEXT NOT NULL, size_padded INTEGER NOT NULL, state TEXT NOT NULL,
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, checked_at INTEGER NOT NULL,
    PRIMARY KEY(doc_id, epoch, manifest_hash, upload_id));
  CREATE INDEX docs_state ON docs(state, expires_at);
  `,
  `ALTER TABLE blobs ADD COLUMN watch_hash TEXT;`,
  // bytes each room-signed voucher has paid for (keyed by issuer and voucherId)
  // an operator takedown: which kind of report, on the blobs and the registrations of a document, and what the outbox tells the sender
  `ALTER TABLE blobs ADD COLUMN takedown TEXT;
   ALTER TABLE docs ADD COLUMN takedown TEXT;
   ALTER TABLE events_outbox ADD COLUMN detail TEXT;`,
  `CREATE TABLE vouchers(id TEXT PRIMARY KEY, used_bytes INTEGER NOT NULL, expires_at INTEGER NOT NULL);
   CREATE TABLE voucher_issuers(issuer TEXT NOT NULL, day INTEGER NOT NULL, used_bytes INTEGER NOT NULL, PRIMARY KEY(issuer, day));`,
];

export type Row = Record<string, unknown>;

export const BLOB_COLS: Record<keyof BlobRow, string> = {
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
  watchHash: "watch_hash",
  purgeAt: "purge_at",
  reminded: "reminded",
  takedown: "takedown",
};

export const toBlob = (r: Row): BlobRow => ({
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
  watchHash: (r.watch_hash as string | null) ?? null,
  purgeAt: (r.purge_at as number | null) ?? null,
  reminded: r.reminded === 1,
  takedown: (r.takedown as string | null) ?? null,
});

export const toDoc = (r: Row): DocRow => ({
  docId: r.doc_id as string,
  epoch: r.epoch as number,
  manifestHash: r.manifest_hash as string,
  uploadId: r.upload_id as string,
  roomId: r.room_id as string,
  envelopeBlob: r.envelope_blob as string,
  rosterBlob: (r.roster_blob as string | null) ?? null,
  bodyBlob: r.body_blob as string,
  sidecars: JSON.parse(r.sidecars as string) as string[],
  sizePadded: r.size_padded as number,
  state: r.state as DocRow["state"],
  createdAt: r.created_at as number,
  expiresAt: r.expires_at as number,
  checkedAt: r.checked_at as number,
  takedown: (r.takedown as string | null) ?? null,
});

export const toUpload = (r: Row): UploadRow => ({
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
           part_count, created_at, expires_at, ttl_days, blob_class, download_limit, downloads_used, delete_hash, purge_at, reminded, watch_hash)
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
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
        b.watchHash,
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
    // The client tag is only kept while an upload is open.
    if (state === "open")
      this.db.prepare("UPDATE uploads SET state = ? WHERE id = ?").run(state, id);
    else this.db.prepare("UPDATE uploads SET state = ?, ip_key = NULL WHERE id = ?").run(state, id);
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
      // a relay that has been down for a month will not want 30-day-old notices: drop them rather than grow forever
      this.db
        .prepare("DELETE FROM events_outbox WHERE delivered_at IS NULL AND at <= ?")
        .run(now - 30 * 86_400);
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
          "SELECT e.seq, e.kind, e.blob_id, e.at, e.detail, b.watch_hash FROM events_outbox e LEFT JOIN blobs b ON b.blob_id = e.blob_id WHERE e.delivered_at IS NULL ORDER BY e.seq LIMIT ?",
        )
        .all(limit) as Row[]
    ).map((r) => ({
      seq: r.seq as number,
      kind: r.kind as OutboxEvent["kind"],
      blobId: r.blob_id as string,
      at: r.at as number,
      ...(r.detail ? { detail: r.detail as string } : {}),
      watch: (r.watch_hash as string | null) ?? null,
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

  async insertDoc(row: DocRow, maxCandidates: number): Promise<"created" | "exists" | "full"> {
    return this.tx(() => {
      const same = this.db
        .prepare(
          "SELECT 1 FROM docs WHERE doc_id = ? AND epoch = ? AND manifest_hash = ? AND upload_id = ?",
        )
        .get(row.docId, row.epoch, row.manifestHash, row.uploadId);
      if (same) return "exists" as const;
      const n = this.db
        .prepare("SELECT COUNT(*) AS n FROM docs WHERE doc_id = ? AND state = 'unanchored'")
        .get(row.docId) as { n: number };
      if (n.n >= maxCandidates) return "full" as const;
      this.db
        .prepare(
          `INSERT INTO docs(doc_id, epoch, manifest_hash, upload_id, room_id, envelope_blob, roster_blob, body_blob,
             sidecars, size_padded, state, created_at, expires_at, checked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        )
        .run(
          row.docId,
          row.epoch,
          row.manifestHash,
          row.uploadId,
          row.roomId,
          row.envelopeBlob,
          row.rosterBlob,
          row.bodyBlob,
          JSON.stringify(row.sidecars),
          row.sizePadded,
          row.state,
          row.createdAt,
          row.expiresAt,
          row.checkedAt,
        );
      return "created" as const;
    });
  }

  async takeVoucherBytes(
    id: string,
    maxBytes: number,
    expiresAt: number,
    bytes: number,
    now: number,
    issuer?: { name: string; bytesPerDay: number },
    open?: { bytesPerDay: number },
  ): Promise<boolean> {
    return this.tx(() => {
      // a voucher that expired more than a day ago is forgotten
      this.db.prepare("DELETE FROM vouchers WHERE expires_at < ?").run(now - 86_400);
      const r = this.db.prepare("SELECT used_bytes FROM vouchers WHERE id = ?").get(id) as
        | { used_bytes: number }
        | undefined;
      const used = r?.used_bytes ?? 0;
      if (used + bytes > maxBytes) return false;
      if (open) {
        const day = Math.floor(now / 86_400);
        const u = this.db
          .prepare("SELECT used_bytes FROM voucher_issuers WHERE issuer = '*' AND day = ?")
          .get(day) as { used_bytes: number } | undefined;
        if ((u?.used_bytes ?? 0) + bytes > open.bytesPerDay) return false;
      }
      if (issuer) {
        // the issuer's whole day over all its vouchers: a room is cheap to make, one issuer must not mint unlimited budget
        const day = Math.floor(now / 86_400);
        this.db.prepare("DELETE FROM voucher_issuers WHERE day < ?").run(day - 2);
        const u = this.db
          .prepare("SELECT used_bytes FROM voucher_issuers WHERE issuer = ? AND day = ?")
          .get(issuer.name, day) as { used_bytes: number } | undefined;
        if ((u?.used_bytes ?? 0) + bytes > issuer.bytesPerDay) return false;
        this.db
          .prepare(
            "INSERT INTO voucher_issuers(issuer, day, used_bytes) VALUES(?, ?, ?) ON CONFLICT(issuer, day) DO UPDATE SET used_bytes = used_bytes + excluded.used_bytes",
          )
          .run(issuer.name, day, bytes);
      }
      if (open) {
        this.db
          .prepare(
            "INSERT INTO voucher_issuers(issuer, day, used_bytes) VALUES('*', ?, ?) ON CONFLICT(issuer, day) DO UPDATE SET used_bytes = used_bytes + excluded.used_bytes",
          )
          .run(Math.floor(now / 86_400), bytes);
      }
      if (r)
        this.db
          .prepare("UPDATE vouchers SET used_bytes = used_bytes + ? WHERE id = ?")
          .run(bytes, id);
      else
        this.db
          .prepare("INSERT INTO vouchers(id, used_bytes, expires_at) VALUES(?, ?, ?)")
          .run(id, bytes, expiresAt);
      return true;
    });
  }

  async takedownDoc(
    docId: string,
    kind: string,
    now: number,
  ): Promise<{ blobs: number; docs: number }> {
    return this.tx(() => {
      const rows = this.db.prepare("SELECT * FROM docs WHERE doc_id = ?").all(docId) as Row[];
      const ids = new Set<string>();
      for (const r of rows.map(toDoc)) {
        ids.add(r.envelopeBlob);
        ids.add(r.bodyBlob);
        if (r.rosterBlob) ids.add(r.rosterBlob);
        for (const sc of r.sidecars) ids.add(sc);
      }
      let blobs = 0;
      for (const id of ids) {
        const res = this.db
          .prepare(
            "UPDATE blobs SET state = 'withdrawn', takedown = ? WHERE blob_id = ? AND state = 'ready' AND takedown IS NULL",
          )
          .run(kind, id);
        if (Number(res.changes) === 1) {
          blobs++;
          this.db
            .prepare(
              "INSERT INTO events_outbox(kind, blob_id, at, detail) VALUES('withdrawn', ?, ?, ?)",
            )
            .run(id, now, kind);
        }
      }
      const d = this.db
        .prepare("UPDATE docs SET takedown = ? WHERE doc_id = ? AND takedown IS NULL")
        .run(kind, docId);
      return { blobs, docs: Number(d.changes) };
    });
  }

  async restoreDoc(docId: string, now: number): Promise<{ blobs: number; docs: number }> {
    return this.tx(() => {
      const rows = (this.db.prepare("SELECT * FROM docs WHERE doc_id = ?").all(docId) as Row[]).map(
        toDoc,
      );
      const ids = new Set<string>();
      for (const r of rows) {
        ids.add(r.envelopeBlob);
        ids.add(r.bodyBlob);
        if (r.rosterBlob) ids.add(r.rosterBlob);
        for (const sc of r.sidecars) ids.add(sc);
      }
      let blobs = 0;
      for (const id of ids) {
        const b = this.db
          .prepare("SELECT takedown, state, expires_at FROM blobs WHERE blob_id = ?")
          .get(id) as
          | { takedown: string | null; state: string; expires_at: number | null }
          | undefined;
        if (!b?.takedown) continue;
        // Only a blob that is still held by us comes back. One the owner deleted or let expire while it was held stays as it is
        // (the mark is cleared either way), and one the owner stopped keeps that stop because the stop clears the mark.
        const live = b.state === "withdrawn" && (b.expires_at === null || b.expires_at > now);
        this.db
          .prepare(
            "UPDATE blobs SET takedown = NULL, state = CASE WHEN ? THEN 'ready' ELSE state END WHERE blob_id = ?",
          )
          .run(live ? 1 : 0, id);
        if (live) {
          blobs++;
          this.db
            .prepare(
              "INSERT INTO events_outbox(kind, blob_id, at, detail) VALUES('restored', ?, ?, ?)",
            )
            .run(id, now, b.takedown);
        }
      }
      const d = this.db
        .prepare("UPDATE docs SET takedown = NULL WHERE doc_id = ? AND takedown IS NOT NULL")
        .run(docId);
      return { blobs, docs: Number(d.changes) };
    });
  }

  async hasLiveSession(
    blobId: string,
    verifierHash: string,
    session: string,
    now: number,
  ): Promise<boolean> {
    return (
      this.db
        .prepare(
          "SELECT 1 AS x FROM sessions WHERE id = ? AND blob_id = ? AND verifier_hash = ? AND expires_at > ?",
        )
        .get(session, blobId, verifierHash, now) !== undefined
    );
  }

  async getAnchoredDocsForBlob(blobId: string): Promise<DocRow[]> {
    // blob ids are 26 base32 characters, so a quoted match in the sidecar list cannot hit another id
    return (
      this.db
        .prepare(
          `SELECT * FROM docs WHERE state = 'anchored' AND
             (body_blob = ?1 OR envelope_blob = ?1 OR roster_blob = ?1 OR sidecars LIKE '%"' || ?1 || '"%')
           ORDER BY epoch DESC, created_at, upload_id`,
        )
        .all(blobId) as Row[]
    ).map(toDoc);
  }

  async getDocRows(docId: string): Promise<DocRow[]> {
    return (
      this.db
        .prepare("SELECT * FROM docs WHERE doc_id = ? ORDER BY epoch, created_at, upload_id")
        .all(docId) as Row[]
    ).map(toDoc);
  }

  async liveUnanchoredDocs(now: number, limit: number): Promise<DocRow[]> {
    return (
      this.db
        .prepare(
          "SELECT * FROM docs WHERE state = 'unanchored' AND expires_at > ? ORDER BY created_at, upload_id LIMIT ?",
        )
        .all(now, limit) as Row[]
    ).map(toDoc);
  }

  async markDocChecked(row: DocRow, now: number): Promise<void> {
    this.db
      .prepare(
        "UPDATE docs SET checked_at = ? WHERE doc_id = ? AND epoch = ? AND manifest_hash = ? AND upload_id = ?",
      )
      .run(now, row.docId, row.epoch, row.manifestHash, row.uploadId);
  }

  async anchorDoc(row: DocRow): Promise<"anchored" | "superseded" | "gone"> {
    return this.tx(() => {
      const key = [row.docId, row.epoch, row.manifestHash, row.uploadId] as const;
      const mine = this.db
        .prepare(
          "SELECT state FROM docs WHERE doc_id = ? AND epoch = ? AND manifest_hash = ? AND upload_id = ?",
        )
        .get(...key) as { state: string } | undefined;
      if (!mine) return "gone" as const;
      const held = this.db
        .prepare("SELECT 1 FROM docs WHERE doc_id = ? AND epoch = ? AND state = 'anchored'")
        .get(row.docId, row.epoch);
      if (held) {
        // the epoch is settled already (this row, or an earlier candidate): a late one changes nothing
        if (mine.state === "anchored") return "anchored" as const;
        this.db
          .prepare(
            "DELETE FROM docs WHERE doc_id = ? AND epoch = ? AND manifest_hash = ? AND upload_id = ? AND state = 'unanchored'",
          )
          .run(...key);
        return "superseded" as const;
      }
      this.db
        .prepare(
          "UPDATE docs SET state = 'anchored' WHERE doc_id = ? AND epoch = ? AND manifest_hash = ? AND upload_id = ?",
        )
        .run(...key);
      this.db
        .prepare(
          "DELETE FROM docs WHERE doc_id = ? AND epoch = ? AND state = 'unanchored' AND NOT (manifest_hash = ? AND upload_id = ?)",
        )
        .run(row.docId, row.epoch, row.manifestHash, row.uploadId);
      return "anchored" as const;
    });
  }

  async deleteDoc(row: DocRow): Promise<void> {
    this.db
      .prepare(
        "DELETE FROM docs WHERE doc_id = ? AND epoch = ? AND manifest_hash = ? AND upload_id = ?",
      )
      .run(row.docId, row.epoch, row.manifestHash, row.uploadId);
  }

  async purgeDocs(now: number): Promise<number> {
    const r = this.db
      .prepare("DELETE FROM docs WHERE state = 'unanchored' AND expires_at <= ?")
      .run(now);
    return Number(r.changes);
  }

  async totalBytes(blobClass: BlobClass): Promise<number> {
    const r = this.db
      .prepare(
        "SELECT COALESCE(SUM(size), 0) AS n FROM blobs WHERE blob_class = ? AND state IN ('pending','verifying','ready','withdrawn','expiring')",
      )
      .get(blobClass) as { n: number };
    return r.n;
  }

  async countOpenUploads(ipTag: string): Promise<number> {
    const r = this.db
      .prepare("SELECT COUNT(*) AS n FROM uploads WHERE state = 'open' AND ip_key = ?")
      .get(ipTag) as { n: number };
    return r.n;
  }

  async pendingBytes(ipTag: string): Promise<number> {
    const r = this.db
      .prepare(
        `SELECT COALESCE(SUM(b.size), 0) AS n FROM blobs b JOIN uploads u ON u.id = b.upload_id
         WHERE u.state = 'open' AND u.ip_key = ? AND b.state = 'pending'`,
      )
      .get(ipTag) as { n: number };
    return r.n;
  }

  close(): void {
    this.db.close();
  }
}
