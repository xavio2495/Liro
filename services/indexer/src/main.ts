#!/usr/bin/env node
import { serve } from "@hono/node-server";
import { ViemChainReader, ViemKeyStatusReader } from "@liro/chain-reader";
import {
  ConfigError,
  Metrics,
  PgOnce,
  RelayAlertSink,
  type Sql,
  safeMessage,
} from "@liro/service-kit";
import { createIndexerApp } from "./app.js";
import { ViemLogSource } from "./chain-source.js";
import { ChainWatch } from "./chainwatch.js";
import { type IndexerConfig, parseIndexerConfig } from "./config.js";
import { Ingestor } from "./ingest.js";
import { KeyStatusIngestor } from "./keystatus.js";
import { PgMirror } from "./mirror.js";
import { writeSnapshots } from "./snapshots.js";
import { IndexerStore } from "./store.js";
import { MultiSink, Watcher, WebhookSink } from "./watcher.js";

const log = (event: string, fields: Record<string, string | number> = {}): void => {
  process.stdout.write(`${JSON.stringify({ t: new Date().toISOString(), event, ...fields })}\n`);
};

async function openSql(config: IndexerConfig): Promise<Sql | undefined> {
  if (!config.databaseUrl) return undefined;
  // imported only here: a SQLite-only deployment never loads the driver
  const { postgresSql } = await import("@liro/service-kit/postgres");
  return postgresSql(config.databaseUrl, { max: 3 });
}

/** The read API on its own: it serves what the job stored in Postgres and reads no chain, so it can scale to zero. */
async function startApi(config: IndexerConfig): Promise<void> {
  const sql = await openSql(config);
  if (!sql) throw new ConfigError("INDEXER_MODE=api needs DATABASE_URL");
  const store = new IndexerStore(":memory:");
  const mirror = await PgMirror.open(sql, store);
  await mirror.pull();
  // follow the job: events are pulled again when the last pull is older than this
  let lastPull = Date.now();
  let pulling: Promise<unknown> | null = null;
  const refresh = async (): Promise<void> => {
    if (Date.now() - lastPull < 5000) return;
    pulling ??= mirror.pull().finally(() => {
      lastPull = Date.now();
      pulling = null;
    });
    await pulling.catch(() => log("pull_error"));
  };
  const status = () => {
    const raw = store.getMeta("job_status");
    const j = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
    const cursor = store.cursor()?.block ?? 0;
    const latest = typeof j.latest === "number" ? j.latest : cursor;
    return {
      cursor,
      latest,
      lagBlocks: Math.max(0, latest - cursor),
      suspectRooms: store
        .rooms()
        .filter((r) => r.suspect)
        .map((r) => r.roomId),
      lastError: (typeof j.lastError === "string" ? j.lastError : null) as string | null,
      verifyErrors: typeof j.verifyErrors === "number" ? j.verifyErrors : 0,
      getLogsErrors: typeof j.getLogsErrors === "number" ? j.getLogsErrors : 0,
      getLogsLatencyMs: typeof j.getLogsLatencyMs === "number" ? j.getLogsLatencyMs : 0,
    };
  };
  const app = createIndexerApp({
    store,
    status,
    maxLagBlocks: config.maxLagBlocks,
    trustedCidrs: config.trustedCidrs,
    perClientPerMinute: config.perClientPerMinute,
    metrics: new Metrics(),
    log,
  });
  const server = serve(
    {
      fetch: async (req) => {
        await refresh();
        return app.fetch(req);
      },
      port: config.port,
      hostname: config.host,
    },
    (i) => log("listening", { port: i.port, mode: "api" }),
  );
  const shutdown = (): void => {
    server.close(() => {
      store.close();
      void sql.close().finally(() => process.exit(0));
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

async function start(): Promise<void> {
  const config = parseIndexerConfig(process.env);
  if (config.mode === "api") return startApi(config);
  const reader = new ViemChainReader({
    rpcUrls: config.chain.rpcUrls,
    address: config.chain.roomsAddress as `0x${string}`,
    expectedChainId: config.chain.evmChainId,
    codeHashes: config.chain.codeHashes,
  });
  // never index a chain or contract that is not the pinned one
  await reader.verifyIdentity();
  // a job keeps its working copy in memory: Postgres is the durable one
  const store = new IndexerStore(
    config.mode === "job" ? ":memory:" : `${config.dataDir}/indexer.sqlite`,
  );
  const sql = await openSql(config);
  const mirror = sql ? await PgMirror.open(sql, store) : undefined;
  if (mirror) log("restored", { events: await mirror.pull() });
  const ingestor = new Ingestor({
    store,
    source: new ViemLogSource(config.chain.roomsAddress as `0x${string}`, {
      rpcUrls: config.chain.rpcUrls,
    }),
    heads: { logHeadOf: (room, block) => reader.logHeadOf(room, block) },
    startBlock: config.chain.startBlock,
    span: config.span,
    parallel: config.parallel,
    log,
  });
  // the key-status contract, when configured: pinned like the rooms contract, with a second view of the logs from the
  // endpoints in the opposite order (with one endpoint there is no second view, and a rotation record is unchecked)
  let keyStatus: KeyStatusIngestor | undefined;
  let verifyKeyStatus: (() => Promise<void>) | undefined;
  if (config.keyStatus) {
    const ks = new ViemKeyStatusReader({
      rpcUrls: config.chain.rpcUrls,
      address: config.keyStatus.address as `0x${string}`,
      expectedChainId: config.chain.evmChainId,
      ...(config.keyStatus.codeHashes ? { codeHashes: config.keyStatus.codeHashes } : {}),
    });
    await ks.verifyIdentity();
    verifyKeyStatus = () => ks.verifyIdentity();
    const addr = config.keyStatus.address as `0x${string}`;
    keyStatus = new KeyStatusIngestor({
      store,
      source: new ViemLogSource(addr, { rpcUrls: config.chain.rpcUrls }),
      state: {
        cardsNotBefore: (a, b) => ks.cardsNotBefore(a, b),
        cardsNotBeforeMany: (a, b) => ks.cardsNotBeforeMany(a, b),
      },
      ...(config.chain.rpcUrls.length > 1
        ? {
            witnesses: [new ViemLogSource(addr, { rpcUrls: [...config.chain.rpcUrls].reverse() })],
          }
        : {}),
      startBlock: config.keyStatus.startBlock,
      span: config.span,
      log,
    });
    if (config.chain.rpcUrls.length < 2) log("keystatus_single_endpoint");
  }
  const metrics = new Metrics();
  metrics.describe(
    "indexer_head_lag_blocks",
    "gauge",
    "Blocks between the chain's head and the indexed block",
  );
  metrics.describe("indexer_getlogs_errors_total", "gauge", "getLogs calls the node refused");
  metrics.describe(
    "indexer_getlogs_latency_ms",
    "gauge",
    "Milliseconds the last getLogs call took",
  );
  metrics.describe(
    "indexer_suspect_rooms",
    "gauge",
    "Rooms whose folded log head differs from the contract's",
  );
  metrics.describe("indexer_verify_errors_total", "gauge", "Head checks that could not be made");
  metrics.describe(
    "indexer_keystatus_suspect_accounts",
    "gauge",
    "Accounts whose stored watermark differs from the key-status contract's",
  );
  metrics.describe(
    "indexer_keystatus_stopped",
    "gauge",
    "1 while key-status ingestion is stopped by an error",
  );
  metrics.describe(
    "indexer_keystatus_unwitnessed_ranges",
    "gauge",
    "Key-status ranges stored without a second node's agreement (rotation records in them are unchecked)",
  );
  metrics.describe("indexer_stopped", "gauge", "1 while ingestion is stopped by an error");

  const app = createIndexerApp({
    store,
    status: () => ingestor.status(),
    maxLagBlocks: config.maxLagBlocks,
    trustedCidrs: config.trustedCidrs,
    perClientPerMinute: config.perClientPerMinute,
    snapshotDir: `${config.dataDir}/snapshots`,
    ...(keyStatus
      ? { keyStatus: { status: () => (keyStatus as KeyStatusIngestor).status() } }
      : {}),
    metrics,
    log,
  });
  const server =
    config.mode === "job"
      ? undefined
      : serve({ fetch: app.fetch, port: config.port, hostname: config.host }, (i) =>
          log("listening", { port: i.port, startBlock: config.chain.startBlock }),
        );

  const sinks = config.watch
    ? [
        ...(config.watch.webhookUrl ? [new WebhookSink(config.watch.webhookUrl)] : []),
        ...(config.watch.relay
          ? [
              new RelayAlertSink(config.watch.relay.url, config.watch.relay.secret, {
                allowHttp: config.profile === "dev",
              }),
            ]
          : []),
      ]
    : [];
  const sink = sinks.length > 0 ? new MultiSink(sinks, log) : undefined;
  const watcher =
    config.watch && sink
      ? new Watcher({
          store,
          sink,
          rooms: config.watch.rooms === "all" ? "all" : new Set(config.watch.rooms),
          maxLagBlocks: config.maxLagBlocks,
          log,
        })
      : undefined;
  const chainWatch =
    config.watch?.rest && sink && watcher
      ? new ChainWatch({
          store,
          sink,
          rest: config.watch.rest,
          accounts: config.watch.accounts,
          upgradeCriticalBlocks: config.watch.upgradeCriticalBlocks,
          notify: (k, active, a) => watcher.notifyWhile(k, active, a),
          log,
        })
      : undefined;
  if (watcher)
    log("watcher_enabled", {
      rooms: config.watch?.rooms === "all" ? "all" : (config.watch?.rooms.length ?? 0),
      accounts: config.watch?.accounts.length ?? 0,
      upgrade: chainWatch ? 1 : 0,
    });
  let running = false;
  const pass = async (): Promise<void> => {
    if (running) return;
    running = true;
    try {
      if (keyStatus) {
        try {
          const k = await keyStatus.step();
          if (k.events > 0) log("keystatus_ingested", { events: k.events });
        } catch (e) {
          log("keystatus_error", { error: safeMessage(e, 160) });
        }
      }
      const r = await ingestor.step();
      if (r.events > 0) log("ingested", { events: r.events, rooms: r.rooms });
      if (watcher) await watcher.scan();
      if (chainWatch) {
        await chainWatch
          .checkUpgrade(ingestor.status().latest)
          .catch(() => log("upgrade_watch_error"));
        await chainWatch.checkAccounts().catch(() => log("key_watch_error"));
      }
    } catch (e) {
      log("ingest_error", { error: safeMessage(e, 160) });
    } finally {
      const s = ingestor.status();
      if (watcher) await watcher.checkHealth(s).catch(() => log("watch_error"));
      if (watcher && keyStatus)
        await watcher.checkKeyStatus(keyStatus.status()).catch(() => log("watch_error"));
      metrics.set("indexer_head_lag_blocks", s.lagBlocks);
      metrics.set("indexer_getlogs_errors_total", s.getLogsErrors);
      metrics.set("indexer_getlogs_latency_ms", s.getLogsLatencyMs ?? 0);
      metrics.set("indexer_suspect_rooms", s.suspectRooms.length);
      metrics.set("indexer_verify_errors_total", s.verifyErrors);
      metrics.set("indexer_stopped", s.lastError ? 1 : 0);
      if (keyStatus) {
        const k = keyStatus.status();
        metrics.set("indexer_keystatus_suspect_accounts", k.suspect.length);
        metrics.set("indexer_keystatus_stopped", k.lastError ? 1 : 0);
        metrics.set("indexer_keystatus_unwitnessed_ranges", k.unwitnessedRanges);
      }
      running = false;
    }
  };
  // stored data is re-checked against the contract now and then: a damaged store marks its rooms suspect
  const audit = async (): Promise<void> => {
    try {
      if (watcher)
        await watcher.checkIdentity(async () => {
          // both pinned contracts: a changed code hash at either address is the alert that matters most
          await reader.verifyIdentity();
          await verifyKeyStatus?.();
        });
      if (keyStatus) {
        const k = await keyStatus.audit();
        if (k.suspect.length > 0) log("keystatus_audit_suspect", { accounts: k.suspect.length });
      }
      const r = await ingestor.audit();
      if (r.suspect.length > 0) log("audit_suspect", { rooms: r.suspect.length });
    } catch {
      log("audit_error");
    }
  };
  // every 6 hours (and once at start) what was verified is written to plain files: the RPC forgets logs after ~39 days
  const snapshot = (): void => {
    try {
      const r = writeSnapshots(store, `${config.dataDir}/snapshots`);
      log("snapshots_written", { rooms: r.rooms, files: r.files });
    } catch {
      log("snapshot_error");
    }
  };
  if (config.mode === "job") {
    // One catch-up run (a scheduled job): take the lock, ingest until caught up or out of time, copy to Postgres, exit.
    // A second run that starts while this one works finds the lock held and leaves at once.
    if (!sql || !mirror) throw new ConfigError("INDEXER_MODE=job needs DATABASE_URL");
    const once = new PgOnce(sql);
    const now = (): number => Math.floor(Date.now() / 1000);
    const me = `${process.pid}-${Date.now()}`;
    if (!(await once.claim("indexer-job", now() + 300, now(), me))) {
      log("job_skipped", { why: "another run holds the lock" });
      process.exit(0);
    }
    const t0 = Date.now();
    let code = 0;
    try {
      for (let i = 0; i < 500 && Date.now() - t0 < config.jobSeconds * 1000; i++) {
        await pass();
        await mirror.sync(); // each pass is durable before the next begins
        const s = ingestor.status();
        if (s.lagBlocks === 0 || s.lastError) break;
      }
      // the identity and stored-data checks: not on every run (they call the chain's node several times)
      if (now() - Number(store.getMeta("audit_at") ?? "0") > 600) {
        await audit();
        store.setMeta("audit_at", String(now()));
      }
      store.setMeta("job_status", JSON.stringify({ ...ingestor.status(), at: now() }));
      await mirror.sync();
      log("job_done", {
        seconds: Math.round((Date.now() - t0) / 1000),
        lag: ingestor.status().lagBlocks,
      });
      if (ingestor.status().lastError) code = 1;
    } catch (e) {
      log("job_error", { error: safeMessage(e, 160) });
      code = 1;
    } finally {
      await once.release("indexer-job", me);
      store.close();
      await sql.close();
    }
    process.exit(code);
  }
  void pass().then(snapshot);
  const snapshotTimer = setInterval(snapshot, 6 * 3600_000);
  const auditTimer = setInterval(() => void audit(), 10 * 60_000);
  const timer = setInterval(() => void pass(), config.pollSeconds * 1000);

  const i = config.metricsAddr.lastIndexOf(":");
  const metricsServer = serve(
    {
      fetch: (req) =>
        new URL(req.url).pathname === "/metrics"
          ? new Response(metrics.render(), {
              headers: { "content-type": "text/plain; version=0.0.4" },
            })
          : new Response(null, { status: 404 }),
      port: Number(config.metricsAddr.slice(i + 1)),
      hostname: config.metricsAddr.slice(0, i),
    },
    () => log("metrics_listening", { addr: config.metricsAddr }),
  );

  const shutdown = (): void => {
    clearInterval(timer);
    clearInterval(auditTimer);
    clearInterval(snapshotTimer);
    metricsServer.close();
    server?.close(() => {
      store.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

start().catch((e) => {
  process.stderr.write(
    `${e instanceof ConfigError || (e instanceof Error && e.name === "ChainIdentityError") ? safeMessage(e, 300) : "the indexer could not start"}\n`,
  );
  process.exit(1);
});
