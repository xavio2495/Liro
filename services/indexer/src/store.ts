// The indexer's own copy of the contract's events: public chain data only. Events are kept in the contract's per-room
// order (`seq`), with the log head after each one, so a client can resume from a sequence number and recompute the head.
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface StoredEvent {
  /** 64 lowercase hex, no 0x. */
  roomId: string;
  seq: number;
  block: number;
  logIndex: number;
  blockHash: string;
  txHash: string;
  /** topics[0..], each 0x + 64 hex. */
  topics: string[];
  data: string;
  /** The room's log head after this event (64 bare hex). */
  head: string;
}

export interface RoomState {
  seq: number;
  head: string;
  /** Set when the head the chain reports for this room differs from the one folded here. */
  suspect: boolean;
}

const MIGRATIONS = [
  `CREATE TABLE events(
    room TEXT NOT NULL, seq INTEGER NOT NULL, block INTEGER NOT NULL, log_index INTEGER NOT NULL,
    block_hash TEXT NOT NULL, tx_hash TEXT NOT NULL, topics TEXT NOT NULL, data TEXT NOT NULL, head TEXT NOT NULL,
    PRIMARY KEY(room, seq));
   CREATE UNIQUE INDEX events_pos ON events(block, log_index);
   CREATE TABLE rooms(room TEXT PRIMARY KEY, seq INTEGER NOT NULL, head TEXT NOT NULL, suspect INTEGER NOT NULL DEFAULT 0);
   CREATE TABLE proposals(id TEXT PRIMARY KEY, room TEXT NOT NULL);
   CREATE TABLE docs(doc TEXT PRIMARY KEY, room TEXT NOT NULL);
   CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);`,
];

type R = Record<string, unknown>;

export class IndexerStore {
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

  /** Runs `fn` in one transaction: a range of events lands whole or not at all. */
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

  /** The last block fully ingested and its hash, or null before the first run. */
  cursor(): { block: number; hash: string } | null {
    const r = this.db.prepare("SELECT v FROM meta WHERE k = 'cursor'").get() as R | undefined;
    return r ? (JSON.parse(r.v as string) as { block: number; hash: string }) : null;
  }
  setCursor(block: number, hash: string): void {
    this.db
      .prepare(
        "INSERT INTO meta(k, v) VALUES('cursor', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
      )
      .run(JSON.stringify({ block, hash }));
  }

  /** The event already stored at a chain position, for the re-read of recent blocks. */
  at(block: number, logIndex: number): StoredEvent | undefined {
    const r = this.db
      .prepare("SELECT * FROM events WHERE block = ? AND log_index = ?")
      .get(block, logIndex) as R | undefined;
    return r && toEvent(r);
  }

  insert(e: StoredEvent): void {
    this.db
      .prepare(
        `INSERT INTO events(room, seq, block, log_index, block_hash, tx_hash, topics, data, head)
         VALUES(?,?,?,?,?,?,?,?,?)`,
      )
      .run(
        e.roomId,
        e.seq,
        e.block,
        e.logIndex,
        e.blockHash,
        e.txHash,
        JSON.stringify(e.topics),
        e.data,
        e.head,
      );
    this.db
      .prepare(
        `INSERT INTO rooms(room, seq, head) VALUES(?,?,?)
         ON CONFLICT(room) DO UPDATE SET seq = excluded.seq, head = excluded.head`,
      )
      .run(e.roomId, e.seq, e.head);
  }

  saveProposal(id: string, room: string): void {
    this.db.prepare("INSERT OR REPLACE INTO proposals(id, room) VALUES(?,?)").run(id, room);
  }
  proposals(): { id: string; room: string }[] {
    return this.db.prepare("SELECT id, room FROM proposals").all() as {
      id: string;
      room: string;
    }[];
  }

  saveDoc(doc: string, room: string): void {
    this.db.prepare("INSERT OR IGNORE INTO docs(doc, room) VALUES(?,?)").run(doc, room);
  }
  roomOfDoc(doc: string): string | undefined {
    const r = this.db.prepare("SELECT room FROM docs WHERE doc = ?").get(doc) as R | undefined;
    return r?.room as string | undefined;
  }

  rooms(): (RoomState & { roomId: string })[] {
    return (this.db.prepare("SELECT * FROM rooms").all() as R[]).map((r) => ({
      roomId: r.room as string,
      seq: r.seq as number,
      head: r.head as string,
      suspect: r.suspect === 1,
    }));
  }
  room(roomId: string): RoomState | undefined {
    const r = this.db.prepare("SELECT * FROM rooms WHERE room = ?").get(roomId) as R | undefined;
    return r && { seq: r.seq as number, head: r.head as string, suspect: r.suspect === 1 };
  }
  markSuspect(roomId: string, suspect: boolean): void {
    this.db.prepare("UPDATE rooms SET suspect = ? WHERE room = ?").run(suspect ? 1 : 0, roomId);
  }

  /** Events of a room after `afterSeq`, in order. */
  events(roomId: string, afterSeq: number, limit: number): StoredEvent[] {
    return (
      this.db
        .prepare("SELECT * FROM events WHERE room = ? AND seq > ? ORDER BY seq LIMIT ?")
        .all(roomId, afterSeq, limit) as R[]
    ).map(toEvent);
  }

  /** Block of the newest event of a room (for the head answer). */
  lastBlock(roomId: string): number {
    const r = this.db.prepare("SELECT MAX(block) AS b FROM events WHERE room = ?").get(roomId) as R;
    return (r.b as number | null) ?? 0;
  }

  /** Events across all rooms after a chain position, in chain order (the watcher's scan). */
  eventsAfterPosition(block: number, logIndex: number, limit: number): StoredEvent[] {
    return (
      this.db
        .prepare(
          `SELECT * FROM events WHERE block > ? OR (block = ? AND log_index > ?)
           ORDER BY block, log_index LIMIT ?`,
        )
        .all(block, block, logIndex, limit) as R[]
    ).map(toEvent);
  }

  /** The chain position of the newest stored event, or null when there is none. */
  lastPosition(): { block: number; logIndex: number } | null {
    const r = this.db
      .prepare("SELECT block, log_index FROM events ORDER BY block DESC, log_index DESC LIMIT 1")
      .get() as R | undefined;
    return r ? { block: r.block as number, logIndex: r.log_index as number } : null;
  }

  getMeta(k: string): string | undefined {
    const r = this.db.prepare("SELECT v FROM meta WHERE k = ?").get(k) as R | undefined;
    return r?.v as string | undefined;
  }
  setMeta(k: string, v: string): void {
    this.db
      .prepare("INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v")
      .run(k, v);
  }

  close(): void {
    this.db.close();
  }
}

const toEvent = (r: R): StoredEvent => ({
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
