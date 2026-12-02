#!/usr/bin/env node
import { serve } from "@hono/node-server";
import { ViemChainReader } from "@liro/chain-reader";
import { ConfigError, Metrics, safeMessage } from "@liro/service-kit";
import { createIndexerApp } from "./app.js";
import { ViemLogSource } from "./chain-source.js";
import { parseIndexerConfig } from "./config.js";
import { Ingestor } from "./ingest.js";
import { writeSnapshots } from "./snapshots.js";
import { IndexerStore } from "./store.js";
import { Watcher, WebhookSink } from "./watcher.js";

const log = (event: string, fields: Record<string, string | number> = {}): void => {
  process.stdout.write(`${JSON.stringify({ t: new Date().toISOString(), event, ...fields })}\n`);
};

async function start(): Promise<void> {
  const config = parseIndexerConfig(process.env);
  const reader = new ViemChainReader({
    rpcUrls: config.chain.rpcUrls,
    address: config.chain.roomsAddress as `0x${string}`,
    expectedChainId: config.chain.evmChainId,
    codeHashes: config.chain.codeHashes,
  });
  // never index a chain or contract that is not the pinned one
  await reader.verifyIdentity();
  const store = new IndexerStore(`${config.dataDir}/indexer.sqlite`);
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
  const metrics = new Metrics();
  metrics.describe(
    "indexer_head_lag_blocks",
    "gauge",
    "Blocks between the chain's head and the indexed block",
  );
  metrics.describe("indexer_getlogs_errors_total", "gauge", "getLogs calls the node refused");
  metrics.describe(
    "indexer_suspect_rooms",
    "gauge",
    "Rooms whose folded log head differs from the contract's",
  );
  metrics.describe("indexer_verify_errors_total", "gauge", "Head checks that could not be made");
  metrics.describe("indexer_stopped", "gauge", "1 while ingestion is stopped by an error");

  const app = createIndexerApp({
    store,
    status: () => ingestor.status(),
    maxLagBlocks: config.maxLagBlocks,
    trustedCidrs: config.trustedCidrs,
    perClientPerMinute: config.perClientPerMinute,
    snapshotDir: `${config.dataDir}/snapshots`,
    metrics,
    log,
  });
  const server = serve({ fetch: app.fetch, port: config.port, hostname: config.host }, (i) =>
    log("listening", { port: i.port, startBlock: config.chain.startBlock }),
  );

  const watcher = config.watch
    ? new Watcher({
        store,
        sink: new WebhookSink(config.watch.webhookUrl),
        rooms: config.watch.rooms === "all" ? "all" : new Set(config.watch.rooms),
        maxLagBlocks: config.maxLagBlocks,
        log,
      })
    : undefined;
  if (watcher)
    log("watcher_enabled", {
      rooms: config.watch?.rooms === "all" ? "all" : (config.watch?.rooms.length ?? 0),
    });
  let running = false;
  const pass = async (): Promise<void> => {
    if (running) return;
    running = true;
    try {
      const r = await ingestor.step();
      if (r.events > 0) log("ingested", { events: r.events, rooms: r.rooms });
      if (watcher) await watcher.scan();
    } catch (e) {
      log("ingest_error", { error: safeMessage(e, 160) });
    } finally {
      const s = ingestor.status();
      if (watcher) await watcher.checkHealth(s).catch(() => log("watch_error"));
      metrics.set("indexer_head_lag_blocks", s.lagBlocks);
      metrics.set("indexer_getlogs_errors_total", s.getLogsErrors);
      metrics.set("indexer_suspect_rooms", s.suspectRooms.length);
      metrics.set("indexer_verify_errors_total", s.verifyErrors);
      metrics.set("indexer_stopped", s.lastError ? 1 : 0);
      running = false;
    }
  };
  // stored data is re-checked against the contract now and then: a damaged store marks its rooms suspect
  const audit = async (): Promise<void> => {
    try {
      if (watcher) await watcher.checkIdentity(() => reader.verifyIdentity());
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
    server.close(() => {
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
