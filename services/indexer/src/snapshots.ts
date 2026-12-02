// Static snapshots of each room's events (SPEC-SERVICES §5, the retention cliff): the public RPC keeps about 39 days of logs,
// so the indexer writes what it has verified to plain files. A client can rebuild a room's history from them with no RPC at
// all, and recompute the log head itself, exactly as it would from the live API. Files are immutable once a chunk is full;
// `head.json` names every file with its SHA-256 so a mirror can be checked.
import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { IndexerStore } from "./store.js";

export const CHUNK_EVENTS = 500;

export interface SnapshotFile {
  name: string;
  fromSeq: number;
  toSeq: number;
  sha256: string;
  /** A full chunk never changes again. */
  complete: boolean;
}

export interface SnapshotHead {
  roomId: string;
  seq: number;
  logHead: string;
  /** The last block the indexer had fully read when this was written. */
  indexedBlock: number;
  files: SnapshotFile[];
}

const sha256 = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");

function writeAtomic(path: string, data: string): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, data, { mode: 0o644 });
  renameSync(tmp, path);
}

/** Writes (or extends) the snapshot of every room that is not suspect. Returns how many files were written. */
export function writeSnapshots(
  store: IndexerStore,
  dir: string,
  chunkEvents = CHUNK_EVENTS,
): { rooms: number; files: number } {
  const cursor = store.cursor()?.block ?? 0;
  let files = 0;
  let rooms = 0;
  for (const room of store.rooms()) {
    if (room.suspect) continue; // never publish what failed the audit
    const roomDir = join(dir, room.roomId);
    mkdirSync(roomDir, { recursive: true, mode: 0o755 });
    const list: SnapshotFile[] = [];
    for (let from = 1; from <= room.seq; from += chunkEvents) {
      const name = `events-${from}.json`;
      const path = join(roomDir, name);
      const to = Math.min(from + chunkEvents - 1, room.seq);
      const complete = to - from + 1 === chunkEvents;
      let body: string | undefined;
      try {
        // a full chunk is never rewritten
        if (complete) body = readFileSync(path, "utf8");
      } catch {
        body = undefined;
      }
      if (body === undefined) {
        const events = store.events(room.roomId, from - 1, chunkEvents).filter((e) => e.seq <= to);
        body = JSON.stringify({
          roomId: room.roomId,
          fromSeq: from,
          toSeq: to,
          complete,
          events: events.map((e) => ({
            seq: e.seq,
            block: e.block,
            logIndex: e.logIndex,
            txHash: e.txHash,
            topics: e.topics,
            data: e.data,
            head: e.head,
          })),
        });
        writeAtomic(path, body);
        files++;
      }
      list.push({ name, fromSeq: from, toSeq: to, sha256: sha256(body), complete });
    }
    const head: SnapshotHead = {
      roomId: room.roomId,
      seq: room.seq,
      logHead: room.head,
      indexedBlock: cursor,
      files: list,
    };
    writeAtomic(join(roomDir, "head.json"), JSON.stringify(head));
    files++;
    rooms++;
  }
  return { rooms, files };
}

/** Rooms that have a snapshot, with the SHA-256 of their head file. */
export function listSnapshots(
  dir: string,
): { roomId: string; seq: number; url: string; sha256: string }[] {
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return [];
  }
  const out: { roomId: string; seq: number; url: string; sha256: string }[] = [];
  for (const roomId of names) {
    if (!/^[0-9a-f]{64}$/.test(roomId)) continue;
    try {
      const raw = readFileSync(join(dir, roomId, "head.json"), "utf8");
      const head = JSON.parse(raw) as SnapshotHead;
      out.push({
        roomId,
        seq: head.seq,
        url: `/v1/snapshots/${roomId}/head.json`,
        sha256: sha256(raw),
      });
    } catch {
      /* a room whose head is not written yet is simply not listed */
    }
  }
  return out;
}

const FILE_RE = /^(head\.json|events-[1-9][0-9]{0,15}\.json)$/;

/** One snapshot file's bytes, or null for anything that is not exactly one of ours (no path ever leaves `dir`). */
export function readSnapshotFile(
  dir: string,
  roomId: string,
  name: string,
): { body: Buffer; immutable: boolean } | null {
  if (!/^[0-9a-f]{64}$/.test(roomId) || !FILE_RE.test(name)) return null;
  try {
    const body = readFileSync(join(dir, roomId, name));
    let immutable = false;
    if (name !== "head.json") {
      immutable = (JSON.parse(body.toString("utf8")) as { complete?: boolean }).complete === true;
    }
    return { body, immutable };
  } catch {
    return null;
  }
}
