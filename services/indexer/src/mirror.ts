// A durable copy of the indexer's data in Postgres, for a host whose disk is ephemeral (Cloud Run). The indexer keeps working
// on its in-process SQLite store, because everything that reads or writes it is synchronous; after each pass this mirror copies
// what is new into Postgres in ONE transaction together with the cursor, so Postgres always holds a consistent prefix. On start,
// `pull` loads that prefix back, and ingestion resumes from the stored cursor (a crash between a pass and its copy only means
// those blocks are read again). Everything copied is public chain data. Events are append-only, so the copy is incremental;
// the small tables (rooms, meta, documents, proposals) are written whole each time.
import { migrate, type Sql, STATE_MIGRATION } from "@liro/service-kit";
import type { IndexerStore, KeyStatusEvent, StoredEvent } from "./store.js";

export const MIRROR_MIGRATIONS: string[] = [
  `
  CREATE TABLE events(
    room TEXT NOT NULL, seq BIGINT NOT NULL, block BIGINT NOT NULL, log_index INTEGER NOT NULL,
    block_hash TEXT NOT NULL, tx_hash TEXT NOT NULL, topics TEXT NOT NULL, data TEXT NOT NULL, head TEXT NOT NULL,
    PRIMARY KEY(room, seq));
  CREATE UNIQUE INDEX events_pos ON events(block, log_index);
  CREATE TABLE rooms(room TEXT PRIMARY KEY, seq BIGINT NOT NULL, head TEXT NOT NULL, suspect INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE proposals(id TEXT PRIMARY KEY, room TEXT NOT NULL);
  CREATE TABLE docs(doc TEXT PRIMARY KEY, room TEXT NOT NULL);
  CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
  CREATE TABLE keystatus_events(
    block BIGINT NOT NULL, log_index INTEGER NOT NULL, block_hash TEXT NOT NULL, tx_hash TEXT NOT NULL,
    kind TEXT NOT NULL, account TEXT NOT NULL, t BIGINT, fingerprint TEXT, cert_hash TEXT,
    topics TEXT NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY(block, log_index));
  `,
  // single-use marks: the job's lock
  STATE_MIGRATION,
];

const BATCH = 500;

/** What the copy and the local store disagree about: loud, never fixed by overwriting. */
export class MirrorError extends Error {
  constructor(
    readonly kind: "mirror_mismatch",
    message: string,
  ) {
    super(message);
    this.name = "MirrorError";
  }
}

export class PgMirror {
  private constructor(
    private readonly sql: Sql,
    private readonly store: IndexerStore,
  ) {}

  static async open(sql: Sql, store: IndexerStore): Promise<PgMirror> {
    await migrate(sql, "indexer", MIRROR_MIGRATIONS);
    return new PgMirror(sql, store);
  }

  /**
   * Loads what Postgres holds that the local store does not have yet: events after the local newest, the small tables whole.
   * Idempotent. A job calls it once at start (the local store is empty); the read API calls it again now and then to follow
   * the job. Returns the number of events loaded.
   */
  async pull(): Promise<number> {
    const { store, sql } = this;
    let n = 0;
    const own = store.lastPosition();
    let pos = { block: own?.block ?? -1, logIndex: own?.logIndex ?? -1 };
    for (;;) {
      const rows = await sql.all<Record<string, unknown>>(
        "SELECT * FROM events WHERE block > ? OR (block = ? AND log_index > ?) ORDER BY block, log_index LIMIT ?",
        [pos.block, pos.block, pos.logIndex, BATCH],
      );
      if (rows.length === 0) break;
      store.tx(() => {
        for (const r of rows) store.insert(toEvent(r));
      });
      n += rows.length;
      const last = rows[rows.length - 1] as Record<string, unknown>;
      pos = { block: last.block as number, logIndex: last.log_index as number };
    }
    for (const r of await sql.all<Record<string, unknown>>("SELECT room, suspect FROM rooms"))
      if (store.room(r.room as string)) store.markSuspect(r.room as string, r.suspect === 1);
    for (const r of await sql.all<{ id: string; room: string }>("SELECT id, room FROM proposals"))
      store.saveProposal(r.id, r.room);
    for (const r of await sql.all<{ doc: string; room: string }>("SELECT doc, room FROM docs"))
      store.saveDoc(r.doc, r.room);
    const kown = store.ksLastPosition();
    let kpos = { block: kown?.block ?? -1, logIndex: kown?.logIndex ?? -1 };
    for (;;) {
      const rows = await sql.all<Record<string, unknown>>(
        "SELECT * FROM keystatus_events WHERE block > ? OR (block = ? AND log_index > ?) ORDER BY block, log_index LIMIT ?",
        [kpos.block, kpos.block, kpos.logIndex, BATCH],
      );
      if (rows.length === 0) break;
      store.tx(() => {
        for (const r of rows) store.ksInsert(toKs(r));
      });
      const last = rows[rows.length - 1] as Record<string, unknown>;
      kpos = { block: last.block as number, logIndex: last.log_index as number };
    }
    // the cursors last: they say how far the events above are complete
    for (const r of await sql.all<{ k: string; v: string }>("SELECT k, v FROM meta")) {
      if (r.k === "cursor") {
        const c = JSON.parse(r.v) as { block: number; hash: string };
        store.setCursor(c.block, c.hash);
      } else store.setMeta(r.k, r.v);
    }
    return n;
  }

  /** Copies what is new into Postgres, in one transaction. Reads the local store first, synchronously, so ingestion cannot interleave. */
  async sync(): Promise<{ events: number; stale?: true }> {
    const { store, sql } = this;
    const mark = await sql.get<{ block: number; log_index: number }>(
      "SELECT block, log_index FROM events ORDER BY block DESC, log_index DESC LIMIT 1",
    );
    const kmark = await sql.get<{ block: number; log_index: number }>(
      "SELECT block, log_index FROM keystatus_events ORDER BY block DESC, log_index DESC LIMIT 1",
    );
    // a consistent snapshot of the local store, taken without yielding
    const events: StoredEvent[] = [];
    let p = { block: mark?.block ?? -1, logIndex: mark?.log_index ?? -1 };
    for (;;) {
      const batch = store.eventsAfterPosition(p.block, p.logIndex, 2000);
      events.push(...batch);
      const last = batch[batch.length - 1];
      if (!last || batch.length < 2000) break;
      p = { block: last.block, logIndex: last.logIndex };
    }
    const ks: KeyStatusEvent[] = [];
    let kp = { block: kmark?.block ?? -1, logIndex: kmark?.log_index ?? -1 };
    for (;;) {
      const batch = store.ksAfterPosition(kp.block, kp.logIndex, 2000);
      ks.push(...batch);
      const last = batch[batch.length - 1];
      if (!last || batch.length < 2000) break;
      kp = { block: last.block, logIndex: last.logIndex };
    }
    const rooms = store.rooms();
    const proposals = store.proposals();
    const docs = store.allDocs();
    const meta = store.allMeta();

    // The view above may be older than the copy (a job whose lock ran out finishing after a newer one): then nothing is written,
    // so the stored cursor, rooms and meta never move back. And what the copy already holds must be what this store holds.
    const localCursor = store.cursor()?.block ?? -1;
    let stale = false;
    await sql.tx(async (t) => {
      const stored = await t.get<{ v: string }>("SELECT v FROM meta WHERE k = 'cursor'");
      const storedBlock = stored ? (JSON.parse(stored.v) as { block: number }).block : -1;
      const newest = await t.get<Record<string, unknown>>(
        "SELECT room, seq, block, log_index, block_hash, head FROM events ORDER BY block DESC, log_index DESC LIMIT 1",
      );
      if (newest) {
        const mine = store.at(newest.block as number, newest.log_index as number);
        if (
          mine &&
          (mine.blockHash !== newest.block_hash ||
            mine.head !== newest.head ||
            mine.roomId !== newest.room ||
            mine.seq !== newest.seq)
        )
          throw new MirrorError(
            "mirror_mismatch",
            `the stored event at block ${String(newest.block)} index ${String(newest.log_index)} differs from this store's`,
          );
        // this store does not have the copy's newest event at all, or the copy moved since the view was taken
        if (
          !mine ||
          newest.block !== (mark?.block ?? -1) ||
          newest.log_index !== (mark?.log_index ?? -1)
        ) {
          stale = true;
          return;
        }
      }
      if (localCursor < storedBlock) {
        stale = true;
        return;
      }
      const knewest = await t.get<Record<string, unknown>>(
        "SELECT block, log_index, block_hash, tx_hash FROM keystatus_events ORDER BY block DESC, log_index DESC LIMIT 1",
      );
      if (knewest) {
        const mine = store.ksAt(knewest.block as number, knewest.log_index as number);
        if (mine && (mine.blockHash !== knewest.block_hash || mine.txHash !== knewest.tx_hash))
          throw new MirrorError(
            "mirror_mismatch",
            `the stored key-status event at block ${String(knewest.block)} differs from this store's`,
          );
        if (
          !mine ||
          knewest.block !== (kmark?.block ?? -1) ||
          knewest.log_index !== (kmark?.log_index ?? -1)
        ) {
          stale = true;
          return;
        }
      }
      for (const e of events) {
        await t.run(
          `INSERT INTO events(room, seq, block, log_index, block_hash, tx_hash, topics, data, head)
           VALUES(?,?,?,?,?,?,?,?,?)`,
          [
            e.roomId,
            e.seq,
            e.block,
            e.logIndex,
            e.blockHash,
            e.txHash,
            JSON.stringify(e.topics),
            e.data,
            e.head,
          ],
        );
      }
      for (const e of ks) {
        await t.run(
          `INSERT INTO keystatus_events(block, log_index, block_hash, tx_hash, kind, account, t, fingerprint, cert_hash, topics, data)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
          [
            e.block,
            e.logIndex,
            e.blockHash,
            e.txHash,
            e.kind,
            e.account,
            e.t ?? null,
            e.fingerprint ?? null,
            e.certHash ?? null,
            JSON.stringify(e.topics),
            e.data,
          ],
        );
      }
      for (const r of rooms) {
        await t.run(
          `INSERT INTO rooms(room, seq, head, suspect) VALUES(?,?,?,?)
           ON CONFLICT(room) DO UPDATE SET seq = excluded.seq, head = excluded.head, suspect = excluded.suspect`,
          [r.roomId, r.seq, r.head, r.suspect ? 1 : 0],
        );
      }
      for (const r of proposals)
        await t.run("INSERT INTO proposals(id, room) VALUES(?,?) ON CONFLICT DO NOTHING", [
          r.id,
          r.room,
        ]);
      for (const r of docs)
        await t.run("INSERT INTO docs(doc, room) VALUES(?,?) ON CONFLICT DO NOTHING", [
          r.doc,
          r.room,
        ]);
      for (const r of meta) {
        await t.run(
          "INSERT INTO meta(k, v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
          [r.k, r.v],
        );
      }
    });
    return stale ? { events: 0, stale: true } : { events: events.length };
  }

  close(): Promise<void> {
    return this.sql.close();
  }
}

const toEvent = (r: Record<string, unknown>): StoredEvent => ({
  roomId: r.room as string,
  seq: r.seq as number,
  block: r.block as number,
  logIndex: r.log_index as number,
  blockHash: r.block_hash as string,
  txHash: r.tx_hash as string,
  topics: JSON.parse(r.topics as string) as string[],
  data: r.data as string,
  head: r.head as string,
});

const toKs = (r: Record<string, unknown>): KeyStatusEvent => ({
  block: r.block as number,
  logIndex: r.log_index as number,
  blockHash: r.block_hash as string,
  txHash: r.tx_hash as string,
  kind: r.kind as "raised" | "rotation",
  account: r.account as string,
  ...(r.t !== null ? { t: r.t as number } : {}),
  ...(r.fingerprint !== null ? { fingerprint: r.fingerprint as string } : {}),
  ...(r.cert_hash !== null ? { certHash: r.cert_hash as string } : {}),
  topics: JSON.parse(r.topics as string) as string[],
  data: r.data as string,
});
