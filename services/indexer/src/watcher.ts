// The watcher (SPEC-SERVICES §6): tells an operator when something happens that they would want to know about at once.
// It runs on the indexer's verified events (a range is stored only after the contract's own log head agrees with it), so
// it cannot be talked out of an alert by a node that hides an event, and it holds no private data: every alert is public
// chain data (a room id, an account address, a role mask) or an operational fact about the indexer itself.
import { type Clock, systemClock } from "@liro/service-kit";
import type { IngestStatus } from "./ingest.js";
import { topicOf } from "./logfold.js";
import type { IndexerStore, StoredEvent } from "./store.js";

export interface Alert {
  /** Stable name of what happened. */
  kind: string;
  severity: "info" | "warning" | "critical";
  /** One line, public data only. */
  message: string;
  roomId?: string;
  seq?: number;
  block?: number;
}

/** Where alerts go. A failure to deliver is reported to the caller, who tries again on the next pass. */
export interface AlertSink {
  send(alert: Alert): Promise<void>;
}

/** What each watched contract event means to an operator. */
const RULES: { event: string; kind: string; severity: Alert["severity"]; say: string }[] = [
  { event: "RolesChanged", kind: "roles_changed", severity: "warning", say: "roles changed" },
  {
    event: "RoleChangeProposed",
    kind: "role_change_proposed",
    severity: "warning",
    say: "a role change was proposed",
  },
  {
    event: "RoleChangeCancelled",
    kind: "role_change_cancelled",
    severity: "info",
    say: "a role change was cancelled",
  },
  {
    event: "CompromiseProposed",
    kind: "compromise_proposed",
    severity: "critical",
    say: "an account was reported compromised (proposed)",
  },
  {
    event: "AccountCompromised",
    kind: "account_compromised",
    severity: "critical",
    say: "an account was marked compromised",
  },
  {
    event: "AdminProposed",
    kind: "admin_proposed",
    severity: "warning",
    say: "a new admin was proposed",
  },
  { event: "AdminAccepted", kind: "admin_accepted", severity: "warning", say: "the admin changed" },
  {
    event: "MigrationProposed",
    kind: "migration_proposed",
    severity: "critical",
    say: "a migration to another contract was proposed",
  },
  {
    event: "MigrationExecuted",
    kind: "migration_executed",
    severity: "critical",
    say: "the room migrated to another contract",
  },
  {
    event: "MigrationCancelled",
    kind: "migration_cancelled",
    severity: "info",
    say: "a migration was cancelled",
  },
  { event: "Paused", kind: "paused", severity: "critical", say: "the room was paused" },
  { event: "Unpaused", kind: "unpaused", severity: "info", say: "the room was unpaused" },
  {
    event: "DocumentRetired",
    kind: "document_retired",
    severity: "info",
    say: "a document was retired",
  },
  { event: "LeavesRevoked", kind: "leaves_revoked", severity: "info", say: "access was revoked" },
];
const BY_TOPIC = new Map(RULES.map((r) => [topicOf(r.event).toLowerCase(), r]));

const short = (h: string) => `${h.slice(0, 10)}…`;

export interface WatcherOptions {
  store: IndexerStore;
  sink: AlertSink;
  /** Rooms to watch (64 bare hex), or "all" for every room this indexer sees. */
  rooms: ReadonlySet<string> | "all";
  clock?: Clock;
  /** An operational alert that is still true is sent again after this many seconds. */
  renotifySeconds?: number;
  /** Blocks of lag that count as an alert. */
  maxLagBlocks?: number;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export class Watcher {
  private readonly clock: Clock;
  private readonly renotify: number;
  private readonly maxLag: number;

  constructor(private readonly o: WatcherOptions) {
    this.clock = o.clock ?? systemClock;
    this.renotify = o.renotifySeconds ?? 86_400;
    this.maxLag = o.maxLagBlocks ?? 100;
  }

  /** What an event means, or null when it is not one an operator is told about. */
  describe(e: StoredEvent): Alert | null {
    const rule = BY_TOPIC.get(e.topics[0]?.toLowerCase() ?? "");
    if (!rule) return null;
    let detail = "";
    if (rule.event === "RolesChanged" && e.topics[2]) {
      const account = `0x${e.topics[2].slice(-40)}`;
      const mask = Number.parseInt(e.data.slice(-2) || "0", 16);
      detail = ` (account ${account}, mask ${mask})`;
    } else if (rule.event === "MigrationProposed" || rule.event === "MigrationExecuted") {
      detail = ` (to 0x${e.data.slice(26, 66)})`;
    }
    return {
      kind: rule.kind,
      severity: rule.severity,
      message: `Room ${short(e.roomId)}: ${rule.say}${detail}.`,
      roomId: e.roomId,
      seq: e.seq,
      block: e.block,
    };
  }

  /**
   * Alerts for events stored since the last scan, in chain order, each exactly once. The position moves only past an
   * alert that was delivered, so a sink that is down gets the same alerts again on the next pass.
   */
  async scan(): Promise<{ sent: number }> {
    const { store, sink, rooms } = this.o;
    const saved = JSON.parse(store.getMeta("watch_pos") ?? '{"block":-1,"logIndex":-1}') as {
      block: number;
      logIndex: number;
    };
    // the first run starts at what exists now: an operator is not flooded with the whole history
    if (store.getMeta("watch_pos") === undefined) {
      const last = store.eventsAfterPosition(-1, -1, 1_000_000).at(-1);
      store.setMeta(
        "watch_pos",
        JSON.stringify(last ? { block: last.block, logIndex: last.logIndex } : saved),
      );
      return { sent: 0 };
    }
    let sent = 0;
    let pos = saved;
    for (;;) {
      const batch = store.eventsAfterPosition(pos.block, pos.logIndex, 200);
      if (batch.length === 0) break;
      for (const e of batch) {
        if (rooms === "all" || rooms.has(e.roomId)) {
          const alert = this.describe(e);
          if (alert) {
            try {
              await sink.send(alert);
              sent++;
            } catch {
              this.o.log?.("alert_delivery_failed", { kind: alert.kind });
              return { sent };
            }
          }
        }
        pos = { block: e.block, logIndex: e.logIndex };
        store.setMeta("watch_pos", JSON.stringify(pos));
      }
    }
    return { sent };
  }

  /** An alert about the service itself; sent when it starts, then again only after the renotify period. */
  private async operational(key: string, alert: Alert): Promise<boolean> {
    const { store, sink } = this.o;
    const now = this.clock.now();
    const last = Number(store.getMeta(`alert:${key}`) ?? "0");
    if (last > 0 && now - last < this.renotify) return false;
    try {
      await sink.send(alert);
    } catch {
      this.o.log?.("alert_delivery_failed", { kind: alert.kind });
      return false;
    }
    store.setMeta(`alert:${key}`, String(now));
    return true;
  }

  /** The alert is true no longer: forget it, so the next time it is true it is sent at once. */
  private cleared(key: string): void {
    this.o.store.setMeta(`alert:${key}`, "0");
  }

  /** Lag, a stopped ingestion and rooms that failed the audit. */
  async checkHealth(s: IngestStatus): Promise<number> {
    let sent = 0;
    const rules: [string, boolean, Alert][] = [
      [
        "lag",
        s.lagBlocks > this.maxLag,
        {
          kind: "indexer_lagging",
          severity: "warning",
          message: `The indexer is ${s.lagBlocks} blocks behind the chain.`,
        },
      ],
      [
        "stopped",
        s.lastError !== null,
        {
          kind: "indexer_stopped",
          severity: "critical",
          message: `Ingestion is failing: ${(s.lastError ?? "").slice(0, 120)}`,
        },
      ],
      [
        "suspect",
        s.suspectRooms.length > 0,
        {
          kind: "rooms_suspect",
          severity: "critical",
          message: `${s.suspectRooms.length} room(s) failed the check against the contract's log head.`,
        },
      ],
    ];
    for (const [key, bad, alert] of rules) {
      if (bad) {
        if (await this.operational(key, alert)) sent++;
      } else this.cleared(key);
    }
    return sent;
  }

  /** The contract at the pinned address is not the pinned one any more (or the chain is not the pinned chain). */
  async checkIdentity(verify: () => Promise<void>): Promise<boolean> {
    try {
      await verify();
      this.cleared("identity");
      return true;
    } catch (e) {
      await this.operational("identity", {
        kind: "contract_identity",
        severity: "critical",
        message: `The contract or chain is not the pinned one: ${(e instanceof Error ? e.message : "unknown").slice(0, 160)}`,
      });
      return false;
    }
  }
}

/** Posts alerts as JSON to an https URL (Slack-compatible: a `text` field, plus the structured fields). */
export class WebhookSink implements AlertSink {
  constructor(
    private readonly url: string,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {
    const u = new URL(url);
    if (u.protocol !== "https:") throw new Error("the alert webhook must be https");
    if (u.username || u.password) throw new Error("the alert webhook must not carry credentials");
  }

  async send(alert: Alert): Promise<void> {
    const res = await this.fetchImpl(this.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ text: `[liro ${alert.severity}] ${alert.message}`, ...alert }),
      redirect: "error",
      signal: AbortSignal.timeout(8_000),
    });
    await res.body?.cancel().catch(() => {});
    if (!res.ok) throw new Error(`the webhook answered ${res.status}`);
  }
}
