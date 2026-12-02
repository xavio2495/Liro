// What the watcher watches on the chain itself, beyond the rooms contract: a planned chain upgrade (the chain halts at a
// block and the contracts' behaviour may change with it) and a change of the registered ML-DSA key of accounts the operator
// names (the sponsor's, an admin's). Both are read from the chain's REST API, public data only. A failed read is not an
// alert: it is logged and tried again on the next pass.
import { type Clock, sha256Hex, systemClock } from "@liro/service-kit";
import type { Alert, AlertSink } from "./watcher.js";

export interface ChainWatchOptions {
  store: { getMeta(k: string): string | undefined; setMeta(k: string, v: string): void };
  sink: AlertSink;
  /** The chain's REST base URL. */
  rest: string;
  /** qor1… addresses whose registered key is watched. */
  accounts: string[];
  /** An upgrade this many blocks away or nearer is critical (the rest are warnings). */
  upgradeCriticalBlocks?: number;
  /** The watcher's "alert while it stays true" helper: sends now, and again only after its renotify period. */
  notify: (key: string, active: boolean, alert: Alert) => Promise<boolean>;
  /** Seconds of failed reads in a row after which the watch says it is blind (default 30 minutes). */
  blindAfterSeconds?: number;
  fetchImpl?: typeof fetch;
  clock?: Clock;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

const MAX_BODY = 64 * 1024;
const NAME = /^[A-Za-z0-9._-]{1,64}$/;

export class ChainWatch {
  private readonly rest: string;
  /** Since when each kind of read has been failing without one good answer in between. */
  private readonly failingSince = new Map<string, number>();
  constructor(private readonly o: ChainWatchOptions) {
    this.rest = o.rest.replace(/\/+$/, "");
  }

  private readFailed(what: string): void {
    if (!this.failingSince.has(what))
      this.failingSince.set(what, (this.o.clock ?? systemClock).now());
  }
  private readOk(what: string): void {
    this.failingSince.delete(what);
  }

  /**
   * A watch that cannot read the chain watches nothing, and a failed read is otherwise only logged: after a long run of failed
   * reads (a wrong address, a firewall, a node down for good) the operator is told, and told again when it works.
   */
  private async settleBlind(): Promise<void> {
    const now = (this.o.clock ?? systemClock).now();
    const limit = this.o.blindAfterSeconds ?? 1800;
    const stuck = [...this.failingSince.entries()].filter(([, since]) => now - since >= limit);
    await this.o.notify("chain_watch_blind", stuck.length > 0, {
      kind: "chain_watch_blind",
      severity: "warning",
      message: `The chain watch cannot read the chain (${stuck.map(([w]) => w).join(", ")}): planned upgrades and key changes are not being watched.`,
    });
  }

  private async get(path: string): Promise<unknown> {
    const res = await (this.o.fetchImpl ?? fetch)(`${this.rest}${path}`, {
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    if (text.length > MAX_BODY) throw new Error("answer too large");
    return JSON.parse(text);
  }

  /** The chain's planned upgrade, if any, against the block the indexer has reached. */
  async checkUpgrade(latestBlock: number): Promise<void> {
    let plan: { name?: unknown; height?: unknown } | null;
    try {
      const body = (await this.get("/cosmos/upgrade/v1beta1/current_plan")) as {
        plan?: { name?: unknown; height?: unknown } | null;
      };
      plan = body.plan ?? null;
    } catch {
      this.o.log?.("upgrade_check_failed");
      this.readFailed("upgrade plan");
      await this.settleBlind();
      return;
    }
    this.readOk("upgrade plan");
    await this.settleBlind();
    const prev = this.o.store.getMeta("upgrade:last");
    const height =
      plan && typeof plan.height === "string" && /^\d{1,16}$/.test(plan.height)
        ? Number(plan.height)
        : null;
    if (prev !== undefined && prev !== "" && prev !== (height === null ? "" : String(height))) {
      // the plan changed or went away: what was said about it is not true any more
      await this.o.notify(`upgrade_planned:${prev}`, false, STUB);
      await this.o.notify(`upgrade_imminent:${prev}`, false, STUB);
    }
    this.o.store.setMeta("upgrade:last", height === null ? "" : String(height));
    if (height === null) return;
    const name = typeof plan?.name === "string" && NAME.test(plan.name) ? plan.name : "unnamed";
    const away = height - latestBlock;
    await this.o.notify(`upgrade_planned:${height}`, true, {
      kind: "upgrade_planned",
      severity: "warning",
      message: `The chain plans the upgrade "${name}" at block ${height} (${away > 0 ? `${away} blocks away` : "reached"}).`,
      block: height,
    });
    await this.o.notify(
      `upgrade_imminent:${height}`,
      away <= (this.o.upgradeCriticalBlocks ?? 1200),
      {
        kind: "upgrade_imminent",
        severity: "critical",
        message: `The chain upgrade "${name}" is ${away > 0 ? `${away} blocks away` : "due now"} (block ${height}).`,
        block: height,
      },
    );
  }

  /**
   * Alerts once for each change of an account's registered ML-DSA key; the first reading is only the baseline. What is
   * compared is the key's fingerprint, the migration key and the height the account was created at (a rotation shows in
   * them); the alert names which of them changed and never carries a key.
   */
  async checkAccounts(): Promise<number> {
    let sent = 0;
    for (const account of this.o.accounts) {
      let now: Reading;
      try {
        const body = (await this.get(
          `/qorechain/pqc/v1/account/${encodeURIComponent(account)}`,
        )) as {
          found?: unknown;
          account?: {
            public_key?: unknown;
            migration_public_key?: unknown;
            created_at_height?: unknown;
          };
        };
        if (typeof body.found !== "boolean") throw new Error("no found flag");
        const a = body.account;
        now =
          body.found && a && typeof a.public_key === "string"
            ? {
                key: sha256Hex(a.public_key),
                migration:
                  typeof a.migration_public_key === "string" && a.migration_public_key !== ""
                    ? sha256Hex(a.migration_public_key)
                    : "",
                height:
                  typeof a.created_at_height === "string" ? a.created_at_height.slice(0, 20) : "",
              }
            : NONE;
      } catch {
        this.o.log?.("key_check_failed");
        this.readFailed("account keys");
        continue;
      }
      this.readOk("account keys");
      const k = `pqc:${account}`;
      const raw = this.o.store.getMeta(k);
      if (raw === undefined) {
        this.o.store.setMeta(k, JSON.stringify(now));
        continue;
      }
      const was = JSON.parse(raw) as Reading;
      const changed = (["key", "migration", "height"] as const).filter((f) => was[f] !== now[f]);
      if (changed.length === 0) continue;
      const what =
        was.key === NONE.key
          ? "it had no key"
          : now.key === NONE.key
            ? "it has no key now"
            : changed.map((f) => FIELD[f]).join(", ");
      try {
        await this.o.sink.send({
          kind: "pqc_key_changed",
          severity: "critical",
          message: `The registered ML-DSA key record of ${account} changed (${what}).`,
        });
      } catch {
        this.o.log?.("alert_delivery_failed", { kind: "pqc_key_changed" });
        continue; // the baseline stays, so the next pass tells again
      }
      this.o.store.setMeta(k, JSON.stringify(now));
      sent++;
    }
    await this.settleBlind();
    return sent;
  }
}

interface Reading {
  key: string;
  migration: string;
  height: string;
}
const NONE: Reading = { key: "none", migration: "", height: "" };
const FIELD = {
  key: "the key",
  migration: "the migration key",
  height: "the registration height",
} as const;

/** Only the key matters when an alert is cleared. */
const STUB: Alert = { kind: "cleared", severity: "info", message: "" };
