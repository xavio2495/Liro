// Reads the LiroKeyStatus contract's events (a raise of an account's "cards before this time are void" watermark, and
// recorded key rotations) and stores them. Unlike the rooms contract this one keeps no log head, so what can be proved is
// narrower, and this file says exactly what it does:
//   - a WATERMARK is contract state: after each range the highest raise stored for an account is compared with
//     `cardsNotBefore(account)` at the range's last block, so an altered or missing raise of an account the store knows is
//     refused before anything is stored. A raise by an account never seen before leaves no trace to compare with.
//   - a ROTATION record is an event and nothing else: no state to compare. The only check is that other endpoints give the
//     same logs for the range (when more than one is configured). A single lying node can hide a rotation from this index.
// Clients treat both as hints: the watermark is read from the contract itself, and a rotation certificate authenticates
// itself (and the record names the transaction, so its receipt can be checked).
import { liroKeyStatusAbi } from "@liro/abi";
import { type Clock, safeMessage, systemClock } from "@liro/service-kit";
import { decodeEventLog, getAbiItem, toEventSelector } from "viem";
import { type ChainLog, HistoryChangedError, type LogSource } from "./ingest.js";
import type { IndexerStore, KeyStatusEvent } from "./store.js";

const bare = (h: string): string => h.toLowerCase().replace(/^0x/, "");

const topic = (name: string): string =>
  toEventSelector(getAbiItem({ abi: liroKeyStatusAbi, name } as never) as never).toLowerCase();
const RAISED = topic("CardsNotBeforeRaised");
const ROTATION = topic("RotationRecorded");

/** An event this contract does not declare, or one that does not decode: ingestion stops rather than guess. */
export class KeyStatusFoldError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KeyStatusFoldError";
  }
}

/** The contract's own state, or other nodes, disproved what the first node returned. Nothing of the range was stored. */
export class KeyStatusVerificationError extends Error {
  constructor(
    readonly accounts: string[],
    readonly reason: "state" | "witness",
  ) {
    super(
      reason === "state"
        ? `the raises read do not match the contract's watermark (${accounts.length} account(s))`
        : "other endpoints returned different logs for the same range",
    );
    this.name = "KeyStatusVerificationError";
  }
}

export interface KeyStatusStateSource {
  /** `cardsNotBefore(account)` as of a block. */
  cardsNotBefore(account: string, block: bigint): Promise<bigint>;
  /** Several accounts at once, in order (at most 256 per call); used when present. */
  cardsNotBeforeMany?(accounts: string[], block: bigint): Promise<bigint[]>;
}

export interface KeyStatusIngestOptions {
  store: IndexerStore;
  source: LogSource;
  /** The contract's state, for the watermark check. Without it nothing is verified (tests only). */
  state?: KeyStatusStateSource;
  /** Other endpoints: each must return the very same logs for a range or the range is refused. */
  witnesses?: LogSource[];
  startBlock: number;
  clock?: Clock;
  span?: number;
  reread?: number;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export interface KeyStatusStatus {
  cursor: number;
  accounts: number;
  /** Accounts whose stored watermark differed from the contract's at the last audit. */
  suspect: string[];
  lastError: string | null;
  /** Ranges compared with no second node (none configured, or it was the same node as the first). */
  unwitnessedRanges: number;
}

/** Decodes one log of the contract; throws KeyStatusFoldError on anything unexpected. */
export function decodeKeyStatusLog(log: ChainLog): Omit<KeyStatusEvent, "blockHash" | "txHash"> {
  const t0 = log.topics[0]?.toLowerCase();
  if (t0 !== RAISED && t0 !== ROTATION)
    throw new KeyStatusFoldError("the contract emitted an event this indexer does not know");
  let decoded: { eventName: string; args: Record<string, unknown> };
  try {
    decoded = decodeEventLog({
      abi: liroKeyStatusAbi,
      topics: log.topics as [`0x${string}`, ...`0x${string}`[]],
      data: log.data,
      strict: true,
    }) as never;
  } catch {
    throw new KeyStatusFoldError("a log of the contract does not decode as its event");
  }
  const base = {
    block: log.block,
    logIndex: log.logIndex,
    topics: [...log.topics],
    data: log.data,
  };
  const a = decoded.args as {
    account: string;
    t?: bigint;
    newKeyFingerprint?: string;
    certHash?: string;
  };
  if (t0 === RAISED) {
    if ((a.t as bigint) > BigInt(Number.MAX_SAFE_INTEGER))
      throw new KeyStatusFoldError("a watermark is larger than this indexer can hold");
    return { ...base, kind: "raised", account: bare(a.account), t: Number(a.t) };
  }
  return {
    ...base,
    kind: "rotation",
    account: bare(a.account),
    fingerprint: bare(a.newKeyFingerprint as string),
    certHash: bare(a.certHash as string),
  };
}

const canon = (l: ChainLog): string =>
  JSON.stringify([
    l.block,
    l.logIndex,
    bare(l.txHash),
    l.topics.map((x) => x.toLowerCase()),
    l.data.toLowerCase(),
  ]);

export class KeyStatusIngestor {
  private readonly span: number;
  private readonly reread: number;
  private lastError: string | null = null;
  private suspect: string[] = [];
  /** When (Unix seconds) each range stored without a second node's agreement was stored: only the last day counts. */
  private unwitnessedAt: number[] = [];

  constructor(private readonly o: KeyStatusIngestOptions) {
    this.span = o.span ?? 10_000;
    this.reread = o.reread ?? 12;
    this.suspect = JSON.parse(o.store.getMeta("ks_suspect") ?? "[]") as string[];
  }

  private nowS(): number {
    return (this.o.clock ?? systemClock).now();
  }
  /** Ranges stored without a witness in the last 24 h (a second node that came back clears the alert after a day). */
  private recentUnwitnessed(): number {
    const cut = this.nowS() - 86_400;
    this.unwitnessedAt = this.unwitnessedAt.filter((t) => t > cut);
    return this.unwitnessedAt.length;
  }

  status(): KeyStatusStatus {
    return {
      cursor: this.o.store.getMeta("ks_cursor") ? Number(this.o.store.getMeta("ks_cursor")) : 0,
      accounts: this.o.store.ksAccounts().length,
      suspect: this.suspect,
      lastError: this.lastError,
      unwitnessedRanges: this.recentUnwitnessed(),
    };
  }

  /** `getLogs` with the answer to "too large": halve the range and read both halves. */
  private async fetchRange(src: LogSource, from: number, to: number): Promise<ChainLog[]> {
    try {
      return await src.getLogs(from, to);
    } catch (e) {
      if (from >= to) throw e;
      const mid = from + Math.floor((to - from) / 2);
      return [
        ...(await this.fetchRange(src, from, mid)),
        ...(await this.fetchRange(src, mid + 1, to)),
      ];
    }
  }

  async step(): Promise<{ events: number }> {
    try {
      const out = await this.stepInner();
      this.lastError = null;
      return out;
    } catch (e) {
      this.lastError = safeMessage(e, 200);
      throw e;
    }
  }

  private async stepInner(): Promise<{ events: number }> {
    const { store, source } = this.o;
    const latest = await source.latestBlock();
    const cur = store.getMeta("ks_cursor");
    const from =
      cur !== undefined
        ? Math.max(this.o.startBlock, Number(cur) - this.reread + 1)
        : this.o.startBlock;
    let events = 0;
    for (let a = from; a <= latest; a += this.span) {
      const b = Math.min(a + this.span - 1, latest);
      const logs = await this.fetchRange(source, a, b);
      this.assertInside(logs, a, b);
      const primary = source.endpointId?.();
      let witnessed = false;
      for (const w of this.o.witnesses ?? []) {
        // a witness that is the very node the first answer came from proves nothing: skip it
        if (primary !== undefined && w.endpointId?.() === primary) continue;
        let other: ChainLog[];
        try {
          other = await this.fetchRange(w, a, b);
        } catch {
          throw new KeyStatusVerificationError([], "witness");
        }
        this.assertInside(other, a, b);
        // read again AFTER the fetch: a witness whose node was down moves on while fetching, and may now be the first node
        if (primary === undefined || w.endpointId?.() !== primary) witnessed = true;
        const mine = logs.map(canon).sort().join("\n");
        if (other.map(canon).sort().join("\n") !== mine) {
          source.penalize?.();
          this.o.log?.("keystatus_witness_disagrees", { from: a, to: b });
          throw new KeyStatusVerificationError([], "witness");
        }
      }
      // With no second node configured on purpose (a testnet deployment) there is nothing to warn about every day: the start-up
      // log says so once. The warning is for a witness that was configured and is not being consulted (the same node, or none).
      if (!witnessed && logs.length > 0 && (this.o.witnesses?.length ?? 0) > 0) {
        if (this.recentUnwitnessed() === 0)
          this.o.log?.("keystatus_unwitnessed", { from: a, to: b });
        this.unwitnessedAt.push(this.nowS());
      }
      events += await this.apply(logs, b);
    }
    return { events };
  }

  /** A log outside the range that was asked for is the node's doing, not the chain's: refuse the answer. */
  private assertInside(logs: ChainLog[], from: number, to: number): void {
    if (logs.some((l) => l.block < from || l.block > to)) {
      this.o.source.penalize?.();
      this.o.log?.("keystatus_log_outside_range", { from, to });
      throw new KeyStatusVerificationError([], "witness");
    }
  }

  private async apply(logs: ChainLog[], endBlock: number): Promise<number> {
    const { store, state } = this.o;
    const ordered = [...logs].sort((x, y) => x.block - y.block || x.logIndex - y.logIndex);
    const fresh: KeyStatusEvent[] = [];
    // the raises of this range, in order, per account
    const watermarks = new Map<string, number>();
    // the watermark an account has at the end of this range: what is stored up to there, and this range's own raises
    const endPos = { block: endBlock + 1, logIndex: 0 };
    const atEnd = (acct: string): number =>
      Math.max(watermarks.get(acct) ?? 0, store.ksWatermark(acct, endPos).t);
    for (const log of ordered) {
      const seen = store.ksAt(log.block, log.logIndex);
      const ev = decodeKeyStatusLog(log);
      const full: KeyStatusEvent = {
        ...ev,
        blockHash: bare(log.blockHash),
        txHash: bare(log.txHash),
      };
      if (seen) {
        // a re-read: it must be the very same event, or the history is not what was stored
        if (
          seen.blockHash !== full.blockHash ||
          seen.txHash !== full.txHash ||
          seen.data !== full.data ||
          JSON.stringify(seen.topics) !== JSON.stringify(full.topics)
        )
          throw new HistoryChangedError(`block ${log.block} differs from what was stored`);
        continue;
      }
      if (full.kind === "raised") {
        // the contract only lets a watermark go up: a lower or equal "raise" cannot come from it
        const before = Math.max(
          watermarks.get(full.account) ?? 0,
          store.ksWatermark(full.account, { block: full.block, logIndex: full.logIndex }).t,
        );
        if ((full.t as number) <= before)
          throw new KeyStatusFoldError("a raise that does not raise the watermark");
        watermarks.set(full.account, full.t as number);
      }
      fresh.push(full);
    }
    // A range with no event at all is checked too when it reaches past the cursor and accounts are stored: a node that
    // returns nothing for a range with a raise in it must not be able to move the cursor past that raise. A re-read that
    // finds nothing new adds no ground and asks the contract nothing.
    const cursorNow = store.getMeta("ks_cursor");
    const newGround = cursorNow === undefined || endBlock > Number(cursorNow);
    if (state && (fresh.length > 0 || (newGround && store.ksAccounts().length > 0))) {
      const bad: string[] = [];
      // the accounts the range touches, and (once it reaches new ground) every stored one: a node that left out all
      // of one account's raises in a range would otherwise go unnoticed
      const cursor = store.getMeta("ks_cursor");
      const check = new Set(watermarks.keys());
      if (cursor === undefined || endBlock >= Number(cursor))
        for (const a of store.ksAccounts()) check.add(a);
      const accounts = [...check];
      let onChain: bigint[];
      try {
        onChain = await this.readWatermarks(state, accounts, BigInt(endBlock));
      } catch {
        throw new KeyStatusVerificationError([], "state");
      }
      accounts.forEach((account, i) => {
        if (BigInt(atEnd(account)) !== onChain[i]) bad.push(account);
      });
      if (bad.length > 0) {
        this.o.source.penalize?.();
        this.o.log?.("keystatus_mismatch", { accounts: bad.length });
        throw new KeyStatusVerificationError(bad, "state");
      }
    }
    store.tx(() => {
      for (const e of fresh) store.ksInsert(e);
      store.setMeta("ks_cursor", String(endBlock));
    });
    return fresh.length;
  }

  private async readWatermarks(
    state: KeyStatusStateSource,
    accounts: string[],
    block: bigint,
  ): Promise<bigint[]> {
    if (!state.cardsNotBeforeMany) {
      const out: bigint[] = [];
      for (const a of accounts) out.push(await state.cardsNotBefore(`0x${a}`, block));
      return out;
    }
    const out: bigint[] = [];
    for (let i = 0; i < accounts.length; i += 256) {
      const part = await state.cardsNotBeforeMany(
        accounts.slice(i, i + 256).map((a) => `0x${a}`),
        block,
      );
      if (part.length !== Math.min(256, accounts.length - i))
        throw new Error("the contract answered a different number of watermarks");
      out.push(...part);
    }
    return out;
  }

  /** Re-checks every stored watermark against the contract at the cursor block; the differing accounts are remembered. */
  async audit(): Promise<{ checked: number; suspect: string[] }> {
    const { store, state } = this.o;
    const cursor = store.getMeta("ks_cursor");
    if (!state || cursor === undefined) return { checked: 0, suspect: [] };
    let checked = 0;
    const suspect: string[] = [];
    for (const a of store.ksAccounts()) {
      try {
        const onChain = await state.cardsNotBefore(`0x${a}`, BigInt(cursor));
        if (BigInt(store.ksWatermark(a).t) !== onChain) suspect.push(a);
        checked++;
      } catch {
        // could not ask: left as it was
      }
    }
    this.suspect = suspect;
    store.setMeta("ks_suspect", JSON.stringify(suspect));
    return { checked, suspect };
  }
}
