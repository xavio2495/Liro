// What the watcher watches on the chain itself, beyond the rooms contract: a planned chain upgrade (the chain halts at a
// block and the contracts' behaviour may change with it) and a change of the registered ML-DSA key of accounts the operator
// names (the sponsor's, an admin's). Both are read from the chain's REST API, public data only. A failed read is not an
// alert: it is logged and tried again on the next pass.
import { type Clock, sha256Hex } from "@liro/service-kit";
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
  fetchImpl?: typeof fetch;
  clock?: Clock;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

const MAX_BODY = 64 * 1024;
const NAME = /^[A-Za-z0-9._-]{1,64}$/;

export class ChainWatch {
  private readonly rest: string;
  constructor(private readonly o: ChainWatchOptions) {
    this.rest = o.rest.replace(/\/+$/, "");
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
      return;
    }
    const prev = this.o.store.getMeta("upgrade:last");
    const height =
      plan && typeof plan.height === "string" && /^\d{1,16}$/.test(plan.height)
        ? Number(plan.height)
        : null;
    if (prev !== undefined && Number(prev) !== height) {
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

  /** Alerts once for each change of an account's registered ML-DSA key; the first reading is only the baseline. */
  async checkAccounts(): Promise<number> {
    let sent = 0;
    for (const account of this.o.accounts) {
      let print: string;
      try {
        const body = (await this.get(
          `/qorechain/pqc/v1/account/${encodeURIComponent(account)}`,
        )) as {
          found?: unknown;
          account?: { public_key?: unknown };
        };
        if (typeof body.found !== "boolean") throw new Error("no found flag");
        print =
          body.found && typeof body.account?.public_key === "string"
            ? sha256Hex(body.account.public_key)
            : "none";
      } catch {
        this.o.log?.("key_check_failed");
        continue;
      }
      const k = `pqc:${account}`;
      const was = this.o.store.getMeta(k);
      if (was === undefined) {
        this.o.store.setMeta(k, print);
        continue;
      }
      if (was === print) continue;
      try {
        await this.o.sink.send({
          kind: "pqc_key_changed",
          severity: "critical",
          message: `The registered ML-DSA key of ${account} changed (${was === "none" ? "it had none" : "a rotation"}).`,
        });
      } catch {
        this.o.log?.("alert_delivery_failed", { kind: "pqc_key_changed" });
        continue; // the baseline stays, so the next pass tells again
      }
      this.o.store.setMeta(k, print);
      sent++;
    }
    return sent;
  }
}

/** Only the key matters when an alert is cleared. */
const STUB: Alert = { kind: "cleared", severity: "info", message: "" };
