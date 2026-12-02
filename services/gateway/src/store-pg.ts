// The gateway's metadata in Postgres (Cloud SQL), for a host whose disk is ephemeral. The same contract as the SQLite store
// (GatewayStore) and the same tests: only ids, sizes, expiry, counters and hashes of bearer tokens, never a token, key or
// content. SQLite's single writer is replaced by a database-wide advisory lock taken by every read-modify-write
// transaction (see Sql.tx), so counters and "limit reached" checks stay exact across instances.
import { migrate, type Sql, type SqlRunner, STATE_MIGRATION } from "@liro/service-kit";
import type { BlobClass } from "./storage/types.js";
import {
  BLOB_COLS,
  type BlobRow,
  type BlobState,
  type DocRow,
  type GatewayStore,
  type MintResult,
  type OutboxEvent,
  type Row,
  toBlob,
  toDoc,
  toUpload,
  type UploadRow,
  type UploadState,
  type VerifierKind,
  type VerifierRow,
} from "./store.js";

export const PG_MIGRATIONS: string[] = [
  `
  CREATE TABLE uploads(
    id TEXT PRIMARY KEY, cap_hash TEXT NOT NULL, state TEXT NOT NULL,
    created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, room_id TEXT, ip_key TEXT);
  CREATE INDEX uploads_expiry ON uploads(state, expires_at);
  CREATE TABLE blobs(
    blob_id TEXT PRIMARY KEY, upload_id TEXT NOT NULL REFERENCES uploads(id), role TEXT NOT NULL,
    size BIGINT NOT NULL, sha256 TEXT, storage_key TEXT NOT NULL, provider_upload_id TEXT,
    state TEXT NOT NULL, mode TEXT NOT NULL, part_size BIGINT NOT NULL, part_count INTEGER NOT NULL,
    created_at BIGINT NOT NULL, expires_at BIGINT, ttl_days INTEGER NOT NULL, blob_class TEXT NOT NULL,
    download_limit INTEGER, downloads_used INTEGER NOT NULL DEFAULT 0, delete_hash TEXT NOT NULL,
    purge_at BIGINT, reminded INTEGER NOT NULL DEFAULT 0, watch_hash TEXT, takedown TEXT);
  CREATE INDEX blobs_expiry ON blobs(state, expires_at);
  CREATE INDEX blobs_upload ON blobs(upload_id);
  CREATE INDEX blobs_purge ON blobs(purge_at);
  CREATE TABLE verifiers(
    blob_id TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, hash TEXT NOT NULL,
    PRIMARY KEY(blob_id, kind, id));
  CREATE TABLE sessions(
    id TEXT PRIMARY KEY, blob_id TEXT NOT NULL, verifier_hash TEXT NOT NULL,
    created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL);
  CREATE INDEX sessions_lookup ON sessions(blob_id, verifier_hash);
  CREATE TABLE events_outbox(
    seq BIGSERIAL PRIMARY KEY, kind TEXT NOT NULL, blob_id TEXT NOT NULL,
    at BIGINT NOT NULL, delivered_at BIGINT, detail TEXT);
  CREATE INDEX outbox_pending ON events_outbox(delivered_at);
  CREATE TABLE docs(
    doc_id TEXT NOT NULL, epoch INTEGER NOT NULL, manifest_hash TEXT NOT NULL, upload_id TEXT NOT NULL,
    room_id TEXT NOT NULL, envelope_blob TEXT NOT NULL, roster_blob TEXT, body_blob TEXT NOT NULL,
    sidecars TEXT NOT NULL, size_padded BIGINT NOT NULL, state TEXT NOT NULL,
    created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, checked_at BIGINT NOT NULL, takedown TEXT,
    PRIMARY KEY(doc_id, epoch, manifest_hash, upload_id));
  CREATE INDEX docs_state ON docs(state, expires_at);
  CREATE TABLE vouchers(id TEXT PRIMARY KEY, used_bytes BIGINT NOT NULL, expires_at BIGINT NOT NULL);
  CREATE TABLE voucher_issuers(
    issuer TEXT NOT NULL, day BIGINT NOT NULL, used_bytes BIGINT NOT NULL, PRIMARY KEY(issuer, day));
  `,
  // counters and single-use marks shared by every instance (limits, spent proofs of work, used receipts)
  STATE_MIGRATION,
];

const DAY = 86_400;
const BLOB_COLUMNS = `blob_id, upload_id, role, size, sha256, storage_key, provider_upload_id, state, mode, part_size,
  part_count, created_at, expires_at, ttl_days, blob_class, download_limit, downloads_used, delete_hash, purge_at, reminded, watch_hash`;
const DOC_KEY = "doc_id = ? AND epoch = ? AND manifest_hash = ? AND upload_id = ?";

export class PgStore implements GatewayStore {
  private constructor(private readonly sql: Sql) {}

  /** Opens the store: applies the migrations first (two instances starting together are serialised). */
  static async open(sql: Sql): Promise<PgStore> {
    await migrate(sql, "gateway", PG_MIGRATIONS);
    return new PgStore(sql);
  }

  private static blobParams(b: BlobRow): unknown[] {
    return [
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
    ];
  }

  async createUpload(u: UploadRow, blobs: BlobRow[], verifiers: VerifierRow[]): Promise<void> {
    await this.sql.tx(async (t) => {
      await t.run(
        "INSERT INTO uploads(id, cap_hash, state, created_at, expires_at, room_id, ip_key) VALUES(?,?,?,?,?,?,?)",
        [u.id, u.capHash, u.state, u.createdAt, u.expiresAt, u.roomId, u.ipKey],
      );
      for (const b of blobs) {
        await t.run(
          `INSERT INTO blobs(${BLOB_COLUMNS}) VALUES(${BLOB_COLUMNS.split(",")
            .map(() => "?")
            .join(",")})`,
          PgStore.blobParams(b),
        );
      }
      for (const v of verifiers) {
        await t.run("INSERT INTO verifiers(blob_id, kind, id, hash) VALUES(?,?,?,?)", [
          v.blobId,
          v.kind,
          v.id,
          v.hash,
        ]);
      }
    });
  }

  async getUpload(id: string): Promise<UploadRow | undefined> {
    const r = await this.sql.get<Row>("SELECT * FROM uploads WHERE id = ?", [id]);
    return r ? toUpload(r) : undefined;
  }

  async setUploadState(id: string, state: UploadState): Promise<void> {
    // The client tag is only kept while an upload is open.
    if (state === "open")
      await this.sql.run("UPDATE uploads SET state = ? WHERE id = ?", [state, id]);
    else
      await this.sql.run("UPDATE uploads SET state = ?, ip_key = NULL WHERE id = ?", [state, id]);
  }

  async getBlobsByUpload(uploadId: string): Promise<BlobRow[]> {
    return (
      await this.sql.all<Row>(
        "SELECT * FROM blobs WHERE upload_id = ? ORDER BY created_at, blob_id",
        [uploadId],
      )
    ).map(toBlob);
  }

  async getBlob(blobId: string): Promise<BlobRow | undefined> {
    const r = await this.sql.get<Row>("SELECT * FROM blobs WHERE blob_id = ?", [blobId]);
    return r ? toBlob(r) : undefined;
  }

  async blobsInState(state: BlobState, limit: number): Promise<BlobRow[]> {
    return (
      await this.sql.all<Row>("SELECT * FROM blobs WHERE state = ? ORDER BY created_at LIMIT ?", [
        state,
        limit,
      ])
    ).map(toBlob);
  }

  private setClause(patch: Partial<Omit<BlobRow, "blobId" | "uploadId">>): {
    sets: string;
    vals: unknown[];
  } {
    const keys = Object.keys(patch) as (keyof BlobRow)[];
    const sets = keys.map((k) => `${BLOB_COLS[k]} = ?`).join(", ");
    const vals = keys.map((k) => {
      const v = patch[k as keyof typeof patch];
      return typeof v === "boolean" ? (v ? 1 : 0) : (v ?? null);
    });
    return { sets, vals };
  }

  async updateBlob(
    blobId: string,
    patch: Partial<Omit<BlobRow, "blobId" | "uploadId">>,
  ): Promise<void> {
    if (Object.keys(patch).length === 0) return;
    const { sets, vals } = this.setClause(patch);
    await this.sql.run(`UPDATE blobs SET ${sets} WHERE blob_id = ?`, [...vals, blobId]);
  }

  async updateBlobIf(
    blobId: string,
    states: BlobState[],
    patch: Partial<Omit<BlobRow, "blobId" | "uploadId">>,
  ): Promise<boolean> {
    if (Object.keys(patch).length === 0) return true;
    const { sets, vals } = this.setClause(patch);
    const marks = states.map(() => "?").join(", ");
    const n = await this.sql.run(
      `UPDATE blobs SET ${sets} WHERE blob_id = ? AND state IN (${marks})`,
      [...vals, blobId, ...states],
    );
    return n > 0;
  }

  async claimExpired(blobId: string, now: number): Promise<boolean> {
    const n = await this.sql.run(
      "UPDATE blobs SET state = 'expiring' WHERE blob_id = ? AND state IN ('ready','withdrawn') AND expires_at IS NOT NULL AND expires_at <= ?",
      [blobId, now],
    );
    return n > 0;
  }

  async getVerifiers(blobId: string, kind: VerifierKind): Promise<VerifierRow[]> {
    return (
      await this.sql.all<Row>("SELECT * FROM verifiers WHERE blob_id = ? AND kind = ?", [
        blobId,
        kind,
      ])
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
    return this.sql.tx(async (t) => {
      const blob = (await t.get<Row>(
        "SELECT download_limit, downloads_used, expires_at FROM blobs WHERE blob_id = ?",
        [a.blobId],
      )) as Row;
      const limit = (blob.download_limit as number | null) ?? null;
      const used = blob.downloads_used as number;
      if (a.session) {
        const s = await t.get<Row>(
          "SELECT id, expires_at FROM sessions WHERE id = ? AND blob_id = ? AND verifier_hash = ? AND expires_at > ?",
          [a.session, a.blobId, a.verifierHash, a.now],
        );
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
      await t.run(
        "INSERT INTO sessions(id, blob_id, verifier_hash, created_at, expires_at) VALUES(?,?,?,?,?)",
        [a.newSession, a.blobId, a.verifierHash, a.now, exp],
      );
      await t.run("UPDATE blobs SET downloads_used = downloads_used + 1 WHERE blob_id = ?", [
        a.blobId,
      ]);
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
      await this.sql.all<Row>(
        "SELECT * FROM blobs WHERE state IN ('ready','withdrawn','expiring') AND expires_at IS NOT NULL AND expires_at <= ? LIMIT ?",
        [now, limit],
      )
    ).map(toBlob);
  }

  async dueReminders(now: number, lead: number, limit: number): Promise<BlobRow[]> {
    return (
      await this.sql.all<Row>(
        "SELECT * FROM blobs WHERE state = 'ready' AND reminded = 0 AND expires_at IS NOT NULL AND expires_at > ? AND expires_at <= ? LIMIT ?",
        [now, now + lead, limit],
      )
    ).map(toBlob);
  }

  async expiredUploads(now: number, limit: number): Promise<UploadRow[]> {
    return (
      await this.sql.all<Row>(
        "SELECT * FROM uploads WHERE state = 'open' AND expires_at <= ? LIMIT ?",
        [now, limit],
      )
    ).map(toUpload);
  }

  async purge(now: number): Promise<number> {
    return this.sql.tx(async (t) => {
      const ids = (
        await t.all<Row>("SELECT blob_id FROM blobs WHERE purge_at IS NOT NULL AND purge_at <= ?", [
          now,
        ])
      ).map((r) => r.blob_id as string);
      for (const id of ids) {
        await t.run("DELETE FROM verifiers WHERE blob_id = ?", [id]);
        await t.run("DELETE FROM sessions WHERE blob_id = ?", [id]);
        await t.run("DELETE FROM blobs WHERE blob_id = ?", [id]);
      }
      await t.run("DELETE FROM sessions WHERE expires_at <= ?", [now]);
      await t.run(
        "DELETE FROM events_outbox WHERE delivered_at IS NOT NULL AND delivered_at <= ?",
        [now - 7 * DAY],
      );
      // a relay that has been down for a month will not want 30-day-old notices: drop them rather than grow forever
      await t.run("DELETE FROM events_outbox WHERE delivered_at IS NULL AND at <= ?", [
        now - 30 * DAY,
      ]);
      await t.run(
        "DELETE FROM uploads WHERE state != 'open' AND expires_at <= ? AND NOT EXISTS (SELECT 1 FROM blobs WHERE blobs.upload_id = uploads.id)",
        [now],
      );
      return ids.length;
    });
  }

  async addEvent(kind: OutboxEvent["kind"], blobId: string, at: number): Promise<void> {
    await this.sql.run("INSERT INTO events_outbox(kind, blob_id, at) VALUES(?,?,?)", [
      kind,
      blobId,
      at,
    ]);
  }

  async pendingEvents(limit: number): Promise<OutboxEvent[]> {
    return (
      await this.sql.all<Row>(
        "SELECT e.seq, e.kind, e.blob_id, e.at, e.detail, b.watch_hash FROM events_outbox e LEFT JOIN blobs b ON b.blob_id = e.blob_id WHERE e.delivered_at IS NULL ORDER BY e.seq LIMIT ?",
        [limit],
      )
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
    if (seqs.length === 0) return;
    await this.sql.run("UPDATE events_outbox SET delivered_at = ? WHERE seq = ANY(?::bigint[])", [
      at,
      `{${seqs.join(",")}}`,
    ]);
  }

  async totalReadyBytes(): Promise<number> {
    const r = await this.sql.get<{ n: number }>(
      "SELECT COALESCE(SUM(size), 0)::bigint AS n FROM blobs WHERE state IN ('ready','pending','withdrawn')",
    );
    return r?.n ?? 0;
  }

  async totalBytes(blobClass: BlobClass): Promise<number> {
    const r = await this.sql.get<{ n: number }>(
      "SELECT COALESCE(SUM(size), 0)::bigint AS n FROM blobs WHERE blob_class = ? AND state IN ('pending','verifying','ready','withdrawn','expiring')",
      [blobClass],
    );
    return r?.n ?? 0;
  }

  async countOpenUploads(ipTag: string): Promise<number> {
    const r = await this.sql.get<{ n: number }>(
      "SELECT COUNT(*) AS n FROM uploads WHERE state = 'open' AND ip_key = ?",
      [ipTag],
    );
    return r?.n ?? 0;
  }

  async pendingBytes(ipTag: string): Promise<number> {
    const r = await this.sql.get<{ n: number }>(
      `SELECT COALESCE(SUM(b.size), 0)::bigint AS n FROM blobs b JOIN uploads u ON u.id = b.upload_id
       WHERE u.state = 'open' AND u.ip_key = ? AND b.state = 'pending'`,
      [ipTag],
    );
    return r?.n ?? 0;
  }

  async insertDoc(row: DocRow, maxCandidates: number): Promise<"created" | "exists" | "full"> {
    return this.sql.tx(async (t) => {
      const same = await t.get(`SELECT 1 AS x FROM docs WHERE ${DOC_KEY}`, [
        row.docId,
        row.epoch,
        row.manifestHash,
        row.uploadId,
      ]);
      if (same) return "exists" as const;
      const n = await t.get<{ n: number }>(
        "SELECT COUNT(*) AS n FROM docs WHERE doc_id = ? AND state = 'unanchored'",
        [row.docId],
      );
      if ((n?.n ?? 0) >= maxCandidates) return "full" as const;
      await t.run(
        `INSERT INTO docs(doc_id, epoch, manifest_hash, upload_id, room_id, envelope_blob, roster_blob, body_blob,
           sidecars, size_padded, state, created_at, expires_at, checked_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        [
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
        ],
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
    return this.sql.tx(async (t) => {
      // a voucher that expired more than a day ago is forgotten
      await t.run("DELETE FROM vouchers WHERE expires_at < ?", [now - DAY]);
      const r = await t.get<{ used_bytes: number }>(
        "SELECT used_bytes FROM vouchers WHERE id = ?",
        [id],
      );
      const used = r?.used_bytes ?? 0;
      if (used + bytes > maxBytes) return false;
      const day = Math.floor(now / DAY);
      if (open) {
        const u = await t.get<{ used_bytes: number }>(
          "SELECT used_bytes FROM voucher_issuers WHERE issuer = '*' AND day = ?",
          [day],
        );
        if ((u?.used_bytes ?? 0) + bytes > open.bytesPerDay) return false;
      }
      if (issuer) {
        // the issuer's whole day over all its vouchers: a room is cheap to make, one issuer must not mint unlimited budget
        await t.run("DELETE FROM voucher_issuers WHERE day < ?", [day - 2]);
        const u = await t.get<{ used_bytes: number }>(
          "SELECT used_bytes FROM voucher_issuers WHERE issuer = ? AND day = ?",
          [issuer.name, day],
        );
        if ((u?.used_bytes ?? 0) + bytes > issuer.bytesPerDay) return false;
        await t.run(
          "INSERT INTO voucher_issuers(issuer, day, used_bytes) VALUES(?, ?, ?) ON CONFLICT(issuer, day) DO UPDATE SET used_bytes = voucher_issuers.used_bytes + excluded.used_bytes",
          [issuer.name, day, bytes],
        );
      }
      if (open) {
        await t.run(
          "INSERT INTO voucher_issuers(issuer, day, used_bytes) VALUES('*', ?, ?) ON CONFLICT(issuer, day) DO UPDATE SET used_bytes = voucher_issuers.used_bytes + excluded.used_bytes",
          [day, bytes],
        );
      }
      if (r)
        await t.run("UPDATE vouchers SET used_bytes = used_bytes + ? WHERE id = ?", [bytes, id]);
      else
        await t.run("INSERT INTO vouchers(id, used_bytes, expires_at) VALUES(?, ?, ?)", [
          id,
          bytes,
          expiresAt,
        ]);
      return true;
    });
  }

  /** The blob ids of every registration of one document. */
  private static blobIdsOf(rows: DocRow[]): Set<string> {
    const ids = new Set<string>();
    for (const r of rows) {
      ids.add(r.envelopeBlob);
      ids.add(r.bodyBlob);
      if (r.rosterBlob) ids.add(r.rosterBlob);
      for (const sc of r.sidecars) ids.add(sc);
    }
    return ids;
  }

  private static async docRows(t: SqlRunner, docId: string): Promise<DocRow[]> {
    return (await t.all<Row>("SELECT * FROM docs WHERE doc_id = ?", [docId])).map(toDoc);
  }

  async takedownDoc(
    docId: string,
    kind: string,
    now: number,
  ): Promise<{ blobs: number; docs: number }> {
    return this.sql.tx(async (t) => {
      const ids = PgStore.blobIdsOf(await PgStore.docRows(t, docId));
      let blobs = 0;
      for (const id of ids) {
        const n = await t.run(
          "UPDATE blobs SET state = 'withdrawn', takedown = ? WHERE blob_id = ? AND state = 'ready' AND takedown IS NULL",
          [kind, id],
        );
        if (n === 1) {
          blobs++;
          await t.run(
            "INSERT INTO events_outbox(kind, blob_id, at, detail) VALUES('withdrawn', ?, ?, ?)",
            [id, now, kind],
          );
        }
      }
      const docs = await t.run(
        "UPDATE docs SET takedown = ? WHERE doc_id = ? AND takedown IS NULL",
        [kind, docId],
      );
      return { blobs, docs };
    });
  }

  async restoreDoc(docId: string, now: number): Promise<{ blobs: number; docs: number }> {
    return this.sql.tx(async (t) => {
      const ids = PgStore.blobIdsOf(await PgStore.docRows(t, docId));
      let blobs = 0;
      for (const id of ids) {
        const b = await t.get<{
          takedown: string | null;
          state: string;
          expires_at: number | null;
        }>("SELECT takedown, state, expires_at FROM blobs WHERE blob_id = ?", [id]);
        if (!b?.takedown) continue;
        // Only a blob that is still held by us comes back. One the owner deleted or let expire while it was held stays as it is
        // (the mark is cleared either way), and one the owner stopped keeps that stop because the stop clears the mark.
        const live = b.state === "withdrawn" && (b.expires_at === null || b.expires_at > now);
        await t.run(
          "UPDATE blobs SET takedown = NULL, state = CASE WHEN ? = 1 THEN 'ready' ELSE state END WHERE blob_id = ?",
          [live ? 1 : 0, id],
        );
        if (live) {
          blobs++;
          await t.run(
            "INSERT INTO events_outbox(kind, blob_id, at, detail) VALUES('restored', ?, ?, ?)",
            [id, now, b.takedown],
          );
        }
      }
      const docs = await t.run(
        "UPDATE docs SET takedown = NULL WHERE doc_id = ? AND takedown IS NOT NULL",
        [docId],
      );
      return { blobs, docs };
    });
  }

  async hasLiveSession(
    blobId: string,
    verifierHash: string,
    session: string,
    now: number,
  ): Promise<boolean> {
    return (
      (await this.sql.get(
        "SELECT 1 AS x FROM sessions WHERE id = ? AND blob_id = ? AND verifier_hash = ? AND expires_at > ?",
        [session, blobId, verifierHash, now],
      )) !== undefined
    );
  }

  async getAnchoredDocsForBlob(blobId: string): Promise<DocRow[]> {
    // blob ids are 26 base32 characters, so a quoted match in the sidecar list cannot hit another id
    return (
      await this.sql.all<Row>(
        `SELECT * FROM docs WHERE state = 'anchored' AND
           (body_blob = ? OR envelope_blob = ? OR roster_blob = ? OR sidecars LIKE '%"' || ? || '"%')
         ORDER BY epoch DESC, created_at, upload_id`,
        [blobId, blobId, blobId, blobId],
      )
    ).map(toDoc);
  }

  async getDocRows(docId: string): Promise<DocRow[]> {
    return (
      await this.sql.all<Row>(
        "SELECT * FROM docs WHERE doc_id = ? ORDER BY epoch, created_at, upload_id",
        [docId],
      )
    ).map(toDoc);
  }

  async liveUnanchoredDocs(now: number, limit: number): Promise<DocRow[]> {
    return (
      await this.sql.all<Row>(
        "SELECT * FROM docs WHERE state = 'unanchored' AND expires_at > ? ORDER BY created_at, upload_id LIMIT ?",
        [now, limit],
      )
    ).map(toDoc);
  }

  async markDocChecked(row: DocRow, now: number): Promise<void> {
    await this.sql.run(`UPDATE docs SET checked_at = ? WHERE ${DOC_KEY}`, [
      now,
      row.docId,
      row.epoch,
      row.manifestHash,
      row.uploadId,
    ]);
  }

  async anchorDoc(row: DocRow): Promise<"anchored" | "superseded" | "gone"> {
    return this.sql.tx(async (t) => {
      const key = [row.docId, row.epoch, row.manifestHash, row.uploadId];
      const mine = await t.get<{ state: string }>(`SELECT state FROM docs WHERE ${DOC_KEY}`, key);
      if (!mine) return "gone" as const;
      const held = await t.get(
        "SELECT 1 AS x FROM docs WHERE doc_id = ? AND epoch = ? AND state = 'anchored'",
        [row.docId, row.epoch],
      );
      if (held) {
        // the epoch is settled already (this row, or an earlier candidate): a late one changes nothing
        if (mine.state === "anchored") return "anchored" as const;
        await t.run(`DELETE FROM docs WHERE ${DOC_KEY} AND state = 'unanchored'`, key);
        return "superseded" as const;
      }
      await t.run(`UPDATE docs SET state = 'anchored' WHERE ${DOC_KEY}`, key);
      await t.run(
        "DELETE FROM docs WHERE doc_id = ? AND epoch = ? AND state = 'unanchored' AND NOT (manifest_hash = ? AND upload_id = ?)",
        [row.docId, row.epoch, row.manifestHash, row.uploadId],
      );
      return "anchored" as const;
    });
  }

  async deleteDoc(row: DocRow): Promise<void> {
    await this.sql.run(`DELETE FROM docs WHERE ${DOC_KEY}`, [
      row.docId,
      row.epoch,
      row.manifestHash,
      row.uploadId,
    ]);
  }

  async purgeDocs(now: number): Promise<number> {
    return this.sql.run("DELETE FROM docs WHERE state = 'unanchored' AND expires_at <= ?", [now]);
  }

  close(): void {
    void this.sql.close();
  }
}
