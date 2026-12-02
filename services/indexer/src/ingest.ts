// Pulls the contract's events from the chain, folds each room's log head as the contract does, stores them, and checks the
// result against the contract's own `logHeadOf`. Nothing here trusts a node: a head that disagrees with the chain's marks
// the room suspect, an unknown event or a changed block hash stops ingestion, and the cursor moves only with its range.
import { LogFold, LogFoldError, topicOf } from "./logfold.js";
import type { IndexerStore } from "./store.js";

export interface ChainLog {
  block: number;
  blockHash: string;
  logIndex: number;
  txHash: string;
  topics: readonly `0x${string}`[];
  data: `0x${string}`;
}

export interface LogSource {
  latestBlock(): Promise<number>;
  blockHash(block: number): Promise<string>;
  /** Every log of the contract between the blocks, inclusive. May refuse a range that is too large or too full. */
  getLogs(from: number, to: number): Promise<ChainLog[]>;
}

export interface HeadSource {
  /** The room's head and sequence the contract reports at a block. */
  logHeadOf(roomId: string, block: bigint): Promise<{ head: string; seq: bigint }>;
}

export interface IngestOptions {
  store: IndexerStore;
  source: LogSource;
  heads?: HeadSource;
  /** First block to read (the block the contract was deployed in). */
  startBlock: number;
  span?: number;
  parallel?: number;
  /** Blocks re-read behind the cursor on each pass, as a cheap safety net. */
  reread?: number;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export class HistoryChangedError extends Error {
  constructor(message: string) {
    super(`history changed: ${message}`);
    this.name = "HistoryChangedError";
  }
}

export interface IngestStatus {
  cursor: number;
  latest: number;
  lagBlocks: number;
  suspectRooms: string[];
  lastError: string | null;
  verifyErrors: number;
  getLogsErrors: number;
}

const DOC_TOPIC_EVENTS = [
  "DocumentAnchored",
  "DocumentSuperseded",
  "DocumentRetired",
  "AccessAttested",
  "LeavesRevoked",
];

const bare = (h: string): string => h.toLowerCase().replace(/^0x/, "");

export class Ingestor {
  private fold = new LogFold();
  private readonly span: number;
  private readonly parallel: number;
  private readonly reread: number;
  private latest = 0;
  private lastError: string | null = null;
  private verifyErrors = 0;
  private getLogsErrors = 0;
  private readonly docTopics: Set<string>;

  constructor(private readonly o: IngestOptions) {
    this.span = o.span ?? 10_000;
    this.parallel = o.parallel ?? 3;
    this.reread = o.reread ?? 12;
    this.docTopics = new Set(DOC_TOPIC_EVENTS.map((n) => topicOf(n).toLowerCase()));
    this.reload();
  }

  /** Rebuilds the in-memory fold from what is stored (at start, and after a range that did not commit). */
  private reload(): void {
    this.fold = new LogFold();
    for (const r of this.o.store.rooms()) {
      this.fold.restore(`0x${r.roomId}`, { seq: r.seq, head: `0x${r.head}` });
    }
    for (const p of this.o.store.proposals()) this.fold.restoreProposal(`0x${p.id}`, `0x${p.room}`);
  }

  status(): IngestStatus {
    const cursor = this.o.store.cursor()?.block ?? 0;
    return {
      cursor,
      latest: this.latest,
      lagBlocks: Math.max(0, this.latest - cursor),
      suspectRooms: this.o.store
        .rooms()
        .filter((r) => r.suspect)
        .map((r) => r.roomId),
      lastError: this.lastError,
      verifyErrors: this.verifyErrors,
      getLogsErrors: this.getLogsErrors,
    };
  }

  /** `getLogs` with the answer to "too large": halve the range and try both halves. */
  private async fetchRange(from: number, to: number): Promise<ChainLog[]> {
    try {
      return await this.o.source.getLogs(from, to);
    } catch (e) {
      this.getLogsErrors++;
      if (from >= to) throw e;
      const mid = from + Math.floor((to - from) / 2);
      return [...(await this.fetchRange(from, mid)), ...(await this.fetchRange(mid + 1, to))];
    }
  }

  /** One pass up to the chain's current block. Throws when it must stop (an unknown event, a changed history). */
  async step(): Promise<{ events: number; rooms: number }> {
    try {
      const out = await this.stepInner();
      this.lastError = null;
      return out;
    } catch (e) {
      this.lastError = e instanceof Error ? e.message : "unknown error";
      throw e;
    }
  }

  private async stepInner(): Promise<{ events: number; rooms: number }> {
    const { store, source } = this.o;
    this.latest = await source.latestBlock();
    const cur = store.cursor();
    const from = cur ? Math.max(this.o.startBlock, cur.block - this.reread + 1) : this.o.startBlock;
    if (from > this.latest) return { events: 0, rooms: 0 };

    const ranges: [number, number][] = [];
    for (let a = from; a <= this.latest; a += this.span) {
      ranges.push([a, Math.min(a + this.span - 1, this.latest)]);
    }
    let events = 0;
    const touched = new Set<string>();
    for (let i = 0; i < ranges.length; i += this.parallel) {
      const group = ranges.slice(i, i + this.parallel);
      // fetched together, applied in order: the fold needs the chain's order
      const fetched = await Promise.all(group.map(([a, b]) => this.fetchRange(a, b)));
      for (const [k, logs] of fetched.entries()) {
        const [, end] = group[k] as [number, number];
        const hash = await source.blockHash(end);
        events += this.apply(logs, end, hash, touched);
      }
    }
    // rooms already marked suspect are asked again every pass, so a room clears once the contract agrees
    for (const r of store.rooms()) if (r.suspect) touched.add(r.roomId);
    await this.verify(touched, this.latest);
    return { events, rooms: touched.size };
  }

  /** Stores one range whole or not at all; returns how many events were new. */
  private apply(logs: ChainLog[], endBlock: number, endHash: string, touched: Set<string>): number {
    const { store } = this.o;
    const ordered = [...logs].sort((a, b) => a.block - b.block || a.logIndex - b.logIndex);
    let added = 0;
    const inRange = new Set<string>();
    try {
      store.tx(() => {
        for (const log of ordered) {
          const seen = store.at(log.block, log.logIndex);
          if (seen) {
            // a re-read: it must be the very same event, or the chain's history is not what we stored
            if (seen.blockHash !== bare(log.blockHash) || seen.txHash !== bare(log.txHash)) {
              throw new HistoryChangedError(`block ${log.block} differs from what was stored`);
            }
            continue;
          }
          const r = this.fold.add({ topics: log.topics, data: log.data });
          const roomId = bare(r.roomId);
          store.insert({
            roomId,
            seq: r.seq,
            block: log.block,
            logIndex: log.logIndex,
            blockHash: bare(log.blockHash),
            txHash: bare(log.txHash),
            topics: [...log.topics],
            data: log.data,
            head: bare(r.head),
          });
          if (r.proposal) store.saveProposal(bare(r.proposal.id), bare(r.proposal.roomId));
          const t0 = log.topics[0]?.toLowerCase();
          if (t0 && this.docTopics.has(t0) && log.topics[2])
            store.saveDoc(bare(log.topics[2]), roomId);
          inRange.add(roomId);
          added++;
        }
        store.setCursor(endBlock, bare(endHash));
      });
    } catch (e) {
      this.reload(); // the fold ran ahead of what committed
      if (e instanceof LogFoldError)
        this.o.log?.("fold_refused", { reason: e.message.slice(0, 120) });
      throw e;
    }
    for (const r of inRange) touched.add(r);
    return added;
  }

  /** Compares each touched room's folded head with the contract's, at the block just ingested. */
  private async verify(rooms: Set<string>, block: number): Promise<void> {
    const { heads, store } = this.o;
    if (!heads) return;
    for (const roomId of rooms) {
      try {
        const onChain = await heads.logHeadOf(roomId, BigInt(block));
        const mine = store.room(roomId);
        if (!mine) continue;
        const same = mine.head === bare(onChain.head) && BigInt(mine.seq) === onChain.seq;
        if (!same) this.o.log?.("head_mismatch", { room: roomId.slice(0, 12) });
        store.markSuspect(roomId, !same);
      } catch {
        this.verifyErrors++; // the chain could not be asked: neither proof nor accusation
      }
    }
  }
}
