// The anchor queue (SPEC-SERVICES §4): checked, signed manifests become contract `anchor`/`anchorBatch` calls, sent one
// writer at a time. Everything outside this file is a port: the checks (signature, uploader role, epoch, budget) and the
// transaction itself, so the queue logic is tested with no chain and no key. Rows are persisted before 202, and a
// batch is persisted as `submitted` before it is sent, so a crash never loses an op or double-sends it unnoticed.
import { randomBytes } from "node:crypto";
import { ApiError, type ClientId, type Clock, safeMessage, Windows } from "@liro/service-kit";
import { type AnchorOp, type AnchorRow, type AnchorState, AnchorStore } from "./anchor-store.js";

export { type AnchorOp, type AnchorRow, type AnchorState, AnchorStore };

export interface AnchorSettings {
  /** Most ops in one transaction (also bounded by calldata bytes). */
  maxBatch: number;
  /** Calldata bytes one transaction may carry (the public gateways refuse a body over 128 KiB; hex doubles it). */
  maxCalldataBytes: number;
  /** Ops waiting or in flight at once; more are refused with 503. */
  maxQueued: number;
  /** Seconds an op may wait before it is given up on. */
  maxQueueAge: number;
  /** Ops accepted per day (all clients), and per client key. */
  maxPerDay: number;
  perClientPerDay: number;
  /** Requests per client per hour, counted BEFORE any work (a decode, a signature check and chain reads). */
  attemptsPerHour: number;
  /** Of those, how many may fail per client per hour; a client past this is refused before the work runs. */
  failuresPerHour: number;
  /** Seconds a recovered in-flight op waits before it may be sent again (its first transaction may still be in the mempool). */
  recoveryGraceSeconds: number;
  /** Operations all the vouchers of ONE issuer may pay for per UTC day (a room is cheap to make: one issuer must not mint unlimited budget). */
  voucherIssuerPerDay: number;
  /** Operations ALL vouchers of issuers nobody named may pay for per UTC day together (accounts and rooms are cheap to make). */
  voucherOpenPerDay: number;
  /** Fees the sponsor may spend per UTC day on anchoring (uqor); 0 means no limit (development only). */
  maxSpendPerDayUqor: number;
  /** The share of the day's budget at which a warning is logged. */
  spendWarnPct: number;
}

export const DEFAULT_ANCHOR_SETTINGS: AnchorSettings = {
  maxBatch: 50,
  maxCalldataBytes: 60_000,
  maxQueued: 2000,
  maxQueueAge: 6 * 3600,
  maxPerDay: 5000,
  perClientPerDay: 200,
  attemptsPerHour: 120,
  failuresPerHour: 20,
  recoveryGraceSeconds: 60,
  maxSpendPerDayUqor: 0,
  voucherIssuerPerDay: 600,
  voucherOpenPerDay: 800,
  spendWarnPct: 80,
};

/** The checks that need no user key: the manifest's signature, the uploader's role, epoch order, voucher or PoW. */
export interface AnchorPrecheck {
  /** Returns the op to anchor, or throws an ApiError with the reason (never a partial answer). */
  check(body: unknown, client: ClientId): Promise<AnchorOp>;
  /** Gives back what `check` spent (a proof of work) when the request queued nothing new: a retry of an op already held. */
  release?(body: unknown): void;
  /** The voucher a checked request carried (a room-paid budget), if any. */
  voucherOf?(
    op: AnchorOp,
  ): { issuer: string; open?: boolean; key: string; maxOps: number; expiresAt: number } | undefined;
}

export type AnchorFailure = "too_large" | "revert" | "unavailable";

export class AnchorSubmitError extends Error {
  constructor(
    readonly kind: AnchorFailure,
    message: string,
    /** Fees already spent before the failure (for example a window that was opened), so the budget still counts them. */
    readonly spentUqor?: number,
  ) {
    super(message);
    this.name = "AnchorSubmitError";
  }
}

export interface AnchorTxPort {
  /** Sends one `anchor` (one op) or `anchorBatch` (several) and returns once it is included. */
  submit(ops: AnchorOp[]): Promise<{ txHash: string; block: number; feeUqor?: number }>;
  /** True when the chain already holds this op's manifest at its epoch (a duplicate or a crash-recovery check). */
  isAnchored(op: AnchorOp): Promise<boolean>;
}

export interface AnchorDeps {
  store: AnchorStore;
  check: AnchorPrecheck;
  tx: AnchorTxPort;
  clock: Clock;
  settings?: Partial<AnchorSettings>;
  /** Called when an op was included (the gateway learns an anchor happened without waiting for its poll). */
  onIncluded?: (row: AnchorRow) => void;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

const DAY = 86_400;
const HOUR = 3600;
/** A day with spend this far ahead of the clock (or less) is taken as a clock that was set back. */
const MAX_CLOCK_SKEW_DAYS = 2;
/** Calldata of anchorBatch: selector + offset + length + 7 words per op. */
export const batchCalldataBytes = (n: number): number =>
  n === 1 ? 4 + 7 * 32 : 4 + 64 + n * 7 * 32;

export interface AnchorStatus {
  id: string;
  state: AnchorState;
  txHash?: string;
  block?: number;
  reason?: string;
}

const publicStatus = (r: AnchorRow): AnchorStatus => ({
  id: r.id,
  state: r.state,
  ...(r.txHash ? { txHash: r.txHash } : {}),
  ...(r.block !== null ? { block: r.block } : {}),
  ...(r.reason ? { reason: r.reason } : {}),
});

export interface AnchorBudget {
  spentUqor: number;
  limitUqor: number;
  /** 0 to 1 and above; 0 when there is no limit. */
  ratio: number;
  /** True while the day's budget is used up: queued ops wait for the next UTC day. */
  stopped: boolean;
  queued: number;
}

export class AnchorService {
  private warnedDay = -1;
  private readonly s: AnchorSettings;
  private readonly w = new Windows();
  private gate: Promise<void> = Promise.resolve();

  constructor(private readonly d: AnchorDeps) {
    this.s = { ...DEFAULT_ANCHOR_SETTINGS, ...d.settings };
    // unless set, one issuer's vouchers together may pay for a few times what one client could do alone in a day
    if (d.settings?.voucherIssuerPerDay === undefined)
      this.s.voucherIssuerPerDay = 3 * this.s.perClientPerDay;
    if (d.settings?.voucherOpenPerDay === undefined)
      this.s.voucherOpenPerDay = this.s.voucherIssuerPerDay + this.s.perClientPerDay;
  }

  /** One writer: drains never overlap, so the sponsor account's nonces and window are used in order. */
  private async exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.gate;
    let done!: () => void;
    this.gate = new Promise<void>((r) => {
      done = r;
    });
    await prev;
    try {
      return await fn();
    } finally {
      done();
    }
  }

  async enqueue(body: unknown, client: ClientId): Promise<AnchorStatus> {
    const { store, clock } = this.d;
    const now = clock.now();
    // Every request costs the sponsor work before it is known to be good, so it is counted first; failures count again.
    for (const [key, max] of [
      [`at:${client.key}`, this.s.attemptsPerHour],
      [`atg:${client.aggregate}`, this.s.attemptsPerHour * 8],
      [`af:${client.key}`, this.s.failuresPerHour],
    ] as const) {
      const wait = this.w.wait(key, 1, HOUR, max, now);
      if (wait > 0) throw new ApiError("RATE_LIMITED", "too many requests, slow down", wait);
    }
    this.w.add(`at:${client.key}`, 1, HOUR, now);
    this.w.add(`atg:${client.aggregate}`, 1, HOUR, now);
    let op: AnchorOp;
    try {
      op = await this.d.check.check(body, client);
    } catch (e) {
      // our own chain trouble is not the client's failure
      if (!(e instanceof ApiError && e.code === "UNAVAILABLE"))
        this.w.add(`af:${client.key}`, 1, HOUR, now);
      throw e;
    }
    const existing = store.find(op);
    if (existing && existing.state !== "failed") {
      this.d.check.release?.(body);
      return publicStatus(existing);
    }
    // a voucher is the room's budget: it replaces the per-client quota (the room's own limit, `maxOps`, is counted below), the
    // sponsor's total per day still holds
    const voucher = this.d.check.voucherOf?.(op);
    for (const [key, max] of [
      [`ac:${client.key}`, this.s.perClientPerDay],
      ["day", this.s.maxPerDay],
    ] as const) {
      if (voucher && key.startsWith("ac:")) continue;
      const wait = this.w.wait(key, 1, DAY, max, now);
      if (wait > 0) throw new ApiError("QUOTA_EXCEEDED", "anchoring limit reached", wait);
    }
    if (store.queuedCount() >= this.s.maxQueued) {
      throw new ApiError("UNAVAILABLE", "the anchor queue is full, try again later", 60);
    }
    if (
      voucher &&
      !store.takeVoucher(
        voucher.key,
        voucher.maxOps,
        voucher.expiresAt,
        now,
        { name: voucher.issuer, perDay: this.s.voucherIssuerPerDay },
        voucher.open ? { perDay: this.s.voucherOpenPerDay } : undefined,
      )
    )
      throw new ApiError(
        "QUOTA_EXCEEDED",
        "this voucher or its issuer has no operations left today",
      );
    if (!voucher) this.w.add(`ac:${client.key}`, 1, DAY, now);
    this.w.add("day", 1, DAY, now);
    if (existing) {
      // a retry of a failed op (the room's role may have been fixed since): queue it again from scratch
      store.update(existing.id, {
        state: "queued",
        attempts: 0,
        nextAt: now,
        reason: null,
        txHash: null,
        block: null,
      });
      const again = store.get(existing.id) as AnchorRow;
      return publicStatus(again);
    }
    const row: AnchorRow = {
      id: randomBytes(12).toString("hex"),
      op,
      state: "queued",
      attempts: 0,
      nextAt: now,
      createdAt: now,
      txHash: null,
      block: null,
      reason: null,
    };
    store.insert(row);
    return publicStatus(row);
  }

  /** Today's UTC day number, never earlier than the newest day that has spend (a clock set back cannot refill the budget). */
  private day(): number {
    const clockDay = Math.floor(this.d.clock.now() / DAY);
    const latest = this.d.store.latestSpendDay();
    // A recorded day a little ahead is a clock that was set back. One far ahead is a clock that was wrong once: it is
    // ignored, or a single bad reading would book every real day against it and stop anchoring for months.
    if (latest > clockDay && latest <= clockDay + MAX_CLOCK_SKEW_DAYS) return latest;
    return clockDay;
  }

  /** What the sponsor has spent today against its limit. */
  budget(): AnchorBudget {
    const spent = this.d.store.spentOn(this.day());
    const limit = this.s.maxSpendPerDayUqor;
    return {
      spentUqor: spent,
      limitUqor: limit,
      ratio: limit > 0 ? spent / limit : 0,
      stopped: limit > 0 && spent >= limit,
      queued: this.d.store.queuedCount(),
    };
  }

  /** Books fees another part of the sponsor spent (receipt anchoring) against the same day's budget. */
  bookSpend(feeUqor: number | undefined): void {
    this.recordSpend(feeUqor);
  }

  private recordSpend(feeUqor: number | undefined): void {
    if (!feeUqor || feeUqor <= 0) return;
    this.d.store.addSpend(this.day(), feeUqor);
    const b = this.budget();
    if (b.limitUqor > 0 && b.ratio * 100 >= this.s.spendWarnPct && this.warnedDay !== this.day()) {
      this.warnedDay = this.day();
      this.d.log?.("anchor_budget_warning", { spentUqor: b.spentUqor, limitUqor: b.limitUqor });
    }
  }

  status(id: string): AnchorStatus {
    if (!/^[0-9a-f]{24}$/.test(id)) throw new ApiError("NOT_FOUND", "no such anchor request");
    const r = this.d.store.get(id);
    if (!r) throw new ApiError("NOT_FOUND", "no such anchor request");
    return publicStatus(r);
  }

  /** Takes due ops in order, cut by count and by calldata bytes. */
  private takeBatch(rows: AnchorRow[]): AnchorRow[] {
    const out: AnchorRow[] = [];
    for (const r of rows) {
      if (out.length >= this.s.maxBatch) break;
      if (batchCalldataBytes(out.length + 1) > this.s.maxCalldataBytes) break;
      out.push(r);
    }
    return out;
  }

  /** One pass: recover what a crash left in flight, then send what is due. */
  drain(): Promise<{ included: number; failed: number; retried: number }> {
    return this.exclusive(async () => {
      const { store, clock, tx } = this.d;
      const tally = { included: 0, failed: 0, retried: 0 };
      // a crash between "submitted" and the answer: the chain says whether it landed
      for (const r of store.submitted()) {
        let landed = false;
        try {
          landed = await tx.isAnchored(r.op);
        } catch {
          continue; // cannot tell now: leave it for the next pass, never send it twice blindly
        }
        if (landed) this.markIncluded(r, null, null, tally);
        else {
          // not on chain YET: its transaction may still be waiting in the mempool, so wait a few blocks, and ask the
          // chain again before it is sent (attempts > 0 marks it as "may already have been sent")
          store.update(r.id, {
            state: "queued",
            attempts: r.attempts + 1,
            nextAt: clock.now() + this.s.recoveryGraceSeconds,
          });
        }
      }
      for (;;) {
        const now = clock.now();
        // the day's fee budget is a hard stop: what is queued waits for the next UTC day
        if (this.budget().stopped) {
          this.d.log?.("anchor_budget_stopped");
          break;
        }
        const due = store.due(now, this.s.maxBatch);
        if (due.length === 0) break;
        const startedIncluded = tally.included;
        // A row that was tried before may have landed although the answer was lost (a receipt timeout): ask the chain
        // first, so it is never sent twice (the second would revert and cost its fee). A chain that cannot be read
        // means wait, not send.
        const fresh: AnchorRow[] = [];
        for (const r of due) {
          if (r.attempts === 0) {
            fresh.push(r);
            continue;
          }
          try {
            if (await tx.isAnchored(r.op)) this.markIncluded(r, null, null, tally);
            else fresh.push(r);
          } catch {
            store.update(r.id, { nextAt: now + 30 });
            tally.retried++;
          }
        }
        const batch = this.takeBatch(fresh);
        if (batch.length === 0) {
          // nothing left to send from this look: go round again only if rows were settled (more may be due), never if the chain is blind
          if (tally.retried === 0 && tally.included > startedIncluded) continue;
          break;
        }
        const before = tally.included + tally.failed + tally.retried;
        await this.sendGroup(batch, tally);
        if (tally.included + tally.failed + tally.retried === before) break;
        if (tally.retried > 0) break; // the chain is struggling: back off until the next pass
      }
      store.purge(clock.now() - 7 * DAY);
      this.w.gc(clock.now(), DAY);
      return tally;
    });
  }

  private markIncluded(
    r: AnchorRow,
    txHash: string | null,
    block: number | null,
    tally: { included: number },
  ): void {
    this.d.store.update(r.id, { state: "included", txHash, block, reason: null });
    tally.included++;
    const done = this.d.store.get(r.id);
    if (done) {
      try {
        this.d.onIncluded?.(done);
      } catch {
        this.d.log?.("anchor_hook_error");
      }
    }
  }

  private fail(r: AnchorRow, reason: string, tally: { failed: number }): void {
    this.d.store.update(r.id, { state: "failed", reason });
    tally.failed++;
  }

  private async sendGroup(
    rows: AnchorRow[],
    tally: { included: number; failed: number; retried: number },
  ): Promise<void> {
    const { store, clock, tx } = this.d;
    for (const r of rows) store.update(r.id, { state: "submitted" });
    try {
      const res = await tx.submit(rows.map((r) => r.op));
      this.recordSpend(res.feeUqor);
      for (const r of rows) this.markIncluded(r, res.txHash, res.block, tally);
      return;
    } catch (e) {
      if (e instanceof AnchorSubmitError) this.recordSpend(e.spentUqor);
      const kind: AnchorFailure = e instanceof AnchorSubmitError ? e.kind : "unavailable";
      const message = safeMessage(e, 200);
      if (kind === "too_large" || kind === "revert") {
        if (rows.length > 1) {
          // one bad op must not take the others down: halve and try each half
          const mid = Math.ceil(rows.length / 2);
          await this.sendGroup(rows.slice(0, mid), tally);
          await this.sendGroup(rows.slice(mid), tally);
          return;
        }
        const only = rows[0] as AnchorRow;
        // a revert may only mean someone else anchored the same thing first
        if (kind === "revert" && (await tx.isAnchored(only.op).catch(() => false))) {
          this.markIncluded(only, null, null, tally);
          return;
        }
        this.fail(
          only,
          kind === "too_large" ? "the request is too large for one transaction" : message,
          tally,
        );
        return;
      }
      // unavailable: keep them, back off, and give up on the very old
      const now = clock.now();
      for (const r of rows) {
        const attempts = r.attempts + 1;
        if (now - r.createdAt > this.s.maxQueueAge) {
          this.fail(r, "the chain could not be reached in time", tally);
        } else {
          store.update(r.id, {
            state: "queued",
            attempts,
            nextAt: now + Math.min(600, 30 * 2 ** Math.min(attempts - 1, 5)),
          });
          tally.retried++;
        }
      }
      this.d.log?.("anchor_unavailable", { ops: rows.length });
    }
  }
}
