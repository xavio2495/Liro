// Fee-grant onboarding (SPEC-SERVICES §4): a new user with zero QOR registers both keys on a grant from the sponsor, then
// the sponsor revokes what is left. The sponsor never sends QOR and never sees a key: it only grants a bounded, restricted,
// short-lived allowance to an address the client names.
import { fromBech32 } from "@cosmjs/encoding";
import { ApiError, type ClientId, type Clock, Pow, requiredBits, Windows } from "@liro/service-kit";
import type { SponsorConfig } from "./config.js";
import { COST_PER_ONBOARDING_UQOR } from "./config.js";
import type { ChainPort, TxPort } from "./ports.js";
import type { OnboardRow, OnboardState, SponsorStore } from "./store.js";

const DAY = 86_400;
/** qor1 + bech32 data characters (no 1, b, i, o), the usual 38 to 58 long. */
export const ADDRESS_RE = /^qor1[02-9ac-hj-np-z]{38,58}$/;

/** A qor1 address whose bech32 checksum is right and which holds a 20-byte account (a typo is refused before any chain read). */
export function isQorAddress(address: string): boolean {
  if (!ADDRESS_RE.test(address)) return false;
  try {
    const d = fromBech32(address, 90);
    return d.prefix === "qor" && d.data.length === 20;
  } catch {
    return false;
  }
}

export interface OnboardStatus {
  state: OnboardState | "none";
  spendLimitUqor?: number;
  expiresAt?: number;
  /** Set when a registration was refused for a type URL the grant does not allow (see `reportNotAllowed`). */
  hint?: string;
}

export interface OnboardDeps {
  store: SponsorStore;
  chain: ChainPort;
  tx: TxPort;
  clock: Clock;
  config: SponsorConfig;
  secret?: Buffer;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export class OnboardService {
  private readonly w = new Windows();
  private readonly pow: Pow;
  private chain: Promise<void> = Promise.resolve();

  constructor(private readonly d: OnboardDeps) {
    this.pow = new Pow(
      d.secret ?? (crypto.getRandomValues(new Uint8Array(32)) as unknown as Buffer),
    );
  }

  get powEnabled(): boolean {
    return this.d.config.onboard.powBits > 0;
  }

  issuePow() {
    return this.pow.issue(requiredBits(this.d.config.onboard.powBits, 0), this.d.clock.now());
  }

  /** Requests run one at a time: a grant is one account's sequence number, and quotas must not race. */
  private async locked<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.chain;
    let done!: () => void;
    this.chain = new Promise<void>((r) => {
      done = r;
    });
    await prev;
    try {
      return await fn();
    } finally {
      done();
    }
  }

  private statusOf(row: OnboardRow | undefined): OnboardStatus {
    if (!row) return { state: "none" };
    return { state: row.state, spendLimitUqor: row.spendLimitUqor, expiresAt: row.expiresAt };
  }

  status(address: string): OnboardStatus {
    this.assertAddress(address);
    return this.statusOf(this.d.store.get(address));
  }

  private assertAddress(address: string): void {
    if (!isQorAddress(address))
      throw new ApiError("BAD_REQUEST", "address must be a valid qor1… address");
  }

  async request(
    address: string,
    client: ClientId,
    solution: { challenge: string; x: string } | undefined,
  ): Promise<OnboardStatus> {
    this.assertAddress(address);
    return this.locked(() => this.requestLocked(address, client, solution));
  }

  private async requestLocked(
    address: string,
    client: ClientId,
    solution: { challenge: string; x: string } | undefined,
  ): Promise<OnboardStatus> {
    const { clock, store, chain, tx, config } = this.d;
    const c = config.onboard;
    const now = clock.now();

    const spent = c.powBits > 0 ? this.pow.check(solution, requiredBits(c.powBits, 0), now) : null;

    const checks: [string, number, number][] = [
      [`oc:${client.key}`, DAY, c.perClientPerDay],
      [`oa:${client.aggregate}`, DAY, c.perClientPerDay * c.aggregateMultiplier],
      [`ad:${address}`, DAY, c.perAddressPerDay],
      ["day", DAY, c.maxPerDay],
    ];
    for (const [key, win, max] of checks) {
      const wait = this.w.wait(key, 1, win, max, now);
      if (wait > 0) throw new ApiError("QUOTA_EXCEEDED", "onboarding limit reached", wait);
    }
    const spendWait = this.w.wait(
      "spend",
      COST_PER_ONBOARDING_UQOR,
      DAY,
      c.maxSpendPerDayUqor,
      now,
    );
    if (spendWait > 0)
      throw new ApiError("QUOTA_EXCEEDED", "the sponsor's daily budget is used up", spendWait);

    const keys = await chain.keysOf(address).catch(() => {
      throw new ApiError("UNAVAILABLE", "the chain cannot be read right now");
    });
    if (keys.pqc && keys.kem) throw new ApiError("CONFLICT", "this address already has both keys");

    const existing = store.get(address);
    if (existing?.state === "granting")
      throw new ApiError("CONFLICT", "a grant for this address is in progress");

    // One allowance per (granter, grantee): a repeat request replaces it (revoke, then grant).
    const onChain = await chain.allowanceOf(address).catch(() => {
      throw new ApiError("UNAVAILABLE", "the chain cannot be read right now");
    });
    for (const [key, win] of checks) this.w.add(key, 1, win, now);
    this.w.add("spend", COST_PER_ONBOARDING_UQOR, DAY, now);
    if (spent) this.pow.consume(spent);

    if (onChain) {
      try {
        await tx.revoke(address);
      } catch (e) {
        this.d.log?.("onboard_revoke_failed", { reason: messageOf(e) });
        throw new ApiError("UNAVAILABLE", "could not replace the earlier grant right now");
      }
    }

    const expiresAt = now + c.ttl;
    const row: OnboardRow = {
      address,
      state: "granting",
      spendLimitUqor: c.spendLimitUqor,
      createdAt: now,
      expiresAt,
      txHash: null,
      error: null,
    };
    store.put(row); // persisted BEFORE the transaction, so a crash is reconciled from the chain, not lost
    try {
      const r = await tx.grant({
        address,
        spendLimitUqor: c.spendLimitUqor,
        expiresAt,
        allowedMsgs: c.allowance === "restricted" ? c.allowedMsgs : [],
      });
      store.put({ ...row, state: "granted", txHash: r.txHash });
    } catch (e) {
      const reason = messageOf(e);
      store.setState(address, "failed", reason.slice(0, 200));
      this.d.log?.("onboard_grant_failed", { reason: reason.slice(0, 120) });
      throw new ApiError(
        "UNAVAILABLE",
        "the grant could not be made right now; try again in a moment",
      );
    }
    return this.statusOf(store.get(address));
  }

  /** The client finished (or says it did): once both keys are really registered, free the slot. */
  async done(address: string): Promise<OnboardStatus> {
    this.assertAddress(address);
    return this.locked(async () => {
      const { store, chain, tx } = this.d;
      const row = store.get(address);
      if (!row || row.state !== "granted")
        throw new ApiError("CONFLICT", "there is no active grant for this address");
      const keys = await chain.keysOf(address).catch(() => {
        throw new ApiError("UNAVAILABLE", "the chain cannot be read right now");
      });
      if (!(keys.pqc && keys.kem))
        throw new ApiError("CONFLICT", "both keys are not registered yet");
      await this.finish(row, tx, chain, "revoked");
      return this.statusOf(store.get(address));
    });
  }

  private async finish(
    row: OnboardRow,
    tx: TxPort,
    chain: ChainPort,
    end: "revoked" | "expired",
  ): Promise<void> {
    const left = await chain.allowanceOf(row.address).catch(() => {
      throw new ApiError("UNAVAILABLE", "the chain cannot be read right now");
    });
    if (!left) {
      this.d.store.setState(row.address, end === "revoked" ? "used" : "expired");
      return;
    }
    try {
      await tx.revoke(row.address);
    } catch (e) {
      this.d.log?.("onboard_revoke_failed", { reason: messageOf(e) });
      throw new ApiError("UNAVAILABLE", "could not revoke right now; it will be retried");
    }
    this.d.store.setState(row.address, end);
  }

  /** One background pass: revoke what lapsed or was finished, retry what failed. */
  async sweep(): Promise<{ revoked: number }> {
    return this.locked(async () => {
      const { store, chain, tx, clock } = this.d;
      const now = clock.now();
      let revoked = 0;
      for (const row of store.grantedRows(50)) {
        try {
          if (row.state === "granting") {
            // the process died between persisting and recording the result: the chain says which it was
            const left = await chain.allowanceOf(row.address);
            if (left) store.put({ ...row, state: "granted" });
            else store.setState(row.address, "failed", "grant not found on chain after a restart");
            continue;
          }
          const keys = await chain.keysOf(row.address);
          if (keys.pqc && keys.kem) {
            await this.finish(row, tx, chain, "revoked");
            revoked++;
          } else if (row.expiresAt <= now) {
            await this.finish(row, tx, chain, "expired");
            revoked++;
          }
        } catch {
          this.d.log?.("onboard_sweep_retry");
        }
      }
      store.purge(now);
      this.pow.gc(now);
      this.w.gc(now, DAY);
      return { revoked };
    });
  }
}

function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : "unknown error";
}
