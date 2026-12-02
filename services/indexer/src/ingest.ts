// Pulls the contract's events from the chain, folds each room's log head as the contract does, stores them, and checks the
// result against the contract's own `logHeadOf`. Nothing here trusts a node: a head that disagrees with the chain's marks
// the room suspect, an unknown event or a changed block hash stops ingestion, and the cursor moves only with its range.
import { safeMessage } from "@liro/service-kit";
import { LogFold, LogFoldError, topicOf } from "./logfold.js";
import type { IndexerStore, StoredEvent } from "./store.js";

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
  /** Called when what this source returned was disproved: prefer another endpoint next time. */
  penalize?(): void;
  /** Which node the last answer came from, when that is known: two views of the logs from one node prove nothing. */
  endpointId?(): string;
}

/** A pass that made the node answer something the contract's own state disproves: nothing was stored. */
export class VerificationFailedError extends Error {
  constructor(readonly rooms: string[]) {
    super(`the events read do not add up to the contract's log head (${rooms.length} room(s))`);
    this.name = "VerificationFailedError";
  }
}

/** The contract could not be asked, so the range was not stored (it is read again on the next pass). */
export class VerificationUnavailableError extends Error {
  constructor() {
    super("the contract's log head could not be read, so the events were not stored yet");
    this.name = "VerificationUnavailableError";
  }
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
  /** How long the last successful `getLogs` call took (milliseconds); 0 before the first. */
  getLogsLatencyMs?: number;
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
  private getLogsLatencyMs = 0;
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
      getLogsLatencyMs: this.getLogsLatencyMs,
    };
  }

  /** `getLogs` with the answer to "too large": halve the range and try both halves. */
  private async fetchRange(from: number, to: number): Promise<ChainLog[]> {
    try {
      const t0 = Date.now();
      const logs = await this.o.source.getLogs(from, to);
      this.getLogsLatencyMs = Date.now() - t0;
      return logs;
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
      this.lastError = safeMessage(e, 200);
      throw e;
    }
  }

  private async stepInner(): Promise<{ events: number; rooms: number }> {
    const { store, source } = this.o;
    this.latest = await source.latestBlock();
    const cur = store.cursor();
    // After a refusal that points at events a node withheld from an earlier range, the next pass reads from the start once
    // (what is stored is skipped; what was hidden is now folded in its place).
    const rewind = store.getMeta("rewind") === "1";
    const from =
      cur && !rewind ? Math.max(this.o.startBlock, cur.block - this.reread + 1) : this.o.startBlock;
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
        events += await this.apply(logs, end, hash, touched);
      }
    }
    if (rewind) store.setMeta("rewind", "0");
    return { events, rooms: touched.size };
  }

  /**
   * Folds one range on a copy, checks every room it touched against the contract's head at the range's last block, and
   * only then stores it whole with the cursor. A range the contract disproves (a node that left an event out, or changed
   * one) is never stored, so a bad answer cannot leave the store wrong: the next pass reads the range again.
   */
  private async apply(
    logs: ChainLog[],
    endBlock: number,
    endHash: string,
    touched: Set<string>,
  ): Promise<number> {
    const { store, heads } = this.o;
    const ordered = [...logs].sort((a, b) => a.block - b.block || a.logIndex - b.logIndex);
    const fold = this.fold.clone();
    const entries: {
      event: StoredEvent;
      proposal?: { id: string; roomId: string };
      doc?: string;
    }[] = [];
    const inRange = new Set<string>();
    for (const log of ordered) {
      const seen = store.at(log.block, log.logIndex);
      if (seen) {
        // a re-read: it must be the very same event, or the chain's history is not what we stored
        if (
          seen.blockHash !== bare(log.blockHash) ||
          seen.txHash !== bare(log.txHash) ||
          seen.data !== log.data ||
          JSON.stringify(seen.topics) !== JSON.stringify([...log.topics])
        ) {
          throw new HistoryChangedError(`block ${log.block} differs from what was stored`);
        }
        continue;
      }
      let r: ReturnType<LogFold["add"]>;
      try {
        r = fold.add({ topics: log.topics, data: log.data });
      } catch (e) {
        if (e instanceof LogFoldError)
          this.o.log?.("fold_refused", { reason: safeMessage(e, 120) });
        throw e;
      }
      const roomId = bare(r.roomId);
      const t0 = log.topics[0]?.toLowerCase();
      entries.push({
        event: {
          roomId,
          seq: r.seq,
          block: log.block,
          logIndex: log.logIndex,
          blockHash: bare(log.blockHash),
          txHash: bare(log.txHash),
          topics: [...log.topics],
          data: log.data,
          head: bare(r.head),
        },
        ...(r.proposal
          ? { proposal: { id: bare(r.proposal.id), roomId: bare(r.proposal.roomId) } }
          : {}),
        ...(t0 && this.docTopics.has(t0) && log.topics[2] ? { doc: bare(log.topics[2]) } : {}),
      });
      inRange.add(roomId);
    }
    if (heads && inRange.size > 0) {
      const bad: string[] = [];
      // Every room already stored is checked too once the range reaches new ground: a node that left out ALL of one
      // room's events in this range would otherwise go unnoticed (that room is not "touched").
      const cursor = store.cursor();
      const toCheck = new Set(inRange);
      if (!cursor || endBlock >= cursor.block) for (const r of store.rooms()) toCheck.add(r.roomId);
      for (const roomId of toCheck) {
        let onChain: { head: string; seq: bigint };
        try {
          onChain = await heads.logHeadOf(roomId, BigInt(endBlock));
        } catch {
          this.verifyErrors++;
          throw new VerificationUnavailableError();
        }
        const mine = fold.headOf(`0x${roomId}`);
        if (bare(mine.head) !== bare(onChain.head) || BigInt(mine.seq) !== onChain.seq)
          bad.push(roomId);
      }
      if (bad.length > 0) {
        // A room this store never saw, whose events do not add up: earlier events of it were probably withheld in a
        // range already stored. Read from the start once more, at most once an hour (what is stored is skipped).
        const unseen = bad.filter((r) => !store.room(r));
        const last = Number(store.getMeta("rewind_at") ?? "0");
        const nowS = Math.floor(Date.now() / 1000);
        if (unseen.length > 0 && nowS - last >= 3600) {
          store.setMeta("rewind", "1");
          store.setMeta("rewind_at", String(nowS));
        }
        this.o.source.penalize?.();
        this.o.log?.("head_mismatch", { rooms: bad.length });
        throw new VerificationFailedError(bad);
      }
    }
    store.tx(() => {
      for (const e of entries) {
        store.insert(e.event);
        if (e.proposal) store.saveProposal(e.proposal.id, e.proposal.roomId);
        if (e.doc) store.saveDoc(e.doc, e.event.roomId);
      }
      store.setCursor(endBlock, bare(endHash));
    });
    this.fold = fold;
    for (const r of inRange) touched.add(r);
    return entries.length;
  }

  /**
   * Checks every stored room against the contract's head at the cursor block and marks the ones that differ. Stored data
   * only gets this wrong if the store itself was damaged, so a suspect room means: do not serve it, rebuild.
   */
  async audit(): Promise<{ checked: number; suspect: string[] }> {
    const { heads, store } = this.o;
    const cursor = store.cursor();
    if (!heads || !cursor) return { checked: 0, suspect: [] };
    let checked = 0;
    for (const r of store.rooms()) {
      try {
        const onChain = await heads.logHeadOf(r.roomId, BigInt(cursor.block));
        const same = r.head === bare(onChain.head) && BigInt(r.seq) === onChain.seq;
        store.markSuspect(r.roomId, !same);
        checked++;
      } catch {
        this.verifyErrors++;
      }
    }
    return {
      checked,
      suspect: store
        .rooms()
        .filter((x) => x.suspect)
        .map((x) => x.roomId),
    };
  }
}
