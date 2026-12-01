#!/usr/bin/env node
// Process entry: env → config → gateway → HTTP server plus the sweeper. Exits non-zero on a bad configuration.
import { serve } from "@hono/node-server";
import { ConfigError, parseConfig } from "./config.js";
import { createGateway } from "./gateway.js";

const log = (event: string, fields: Record<string, string | number> = {}): void => {
  process.stdout.write(`${JSON.stringify({ t: new Date().toISOString(), event, ...fields })}\n`);
};

let config: ReturnType<typeof parseConfig>;
try {
  config = parseConfig(process.env);
} catch (e) {
  process.stderr.write(`${e instanceof ConfigError ? e.message : "invalid configuration"}\n`);
  process.exit(1);
}

const gw = createGateway(config, { log });
// No chain reader is wired yet (it needs the V2 contract ABI): registrations stay "unanchored" and expire after 24 h.
log("chain_not_configured");
const server = serve({ fetch: gw.app.fetch, port: config.port, hostname: config.host }, (info) => {
  log("listening", { port: info.port, storage: config.storage.kind, profile: config.profile });
});

void gw.service.runVerifier();
const timer = setInterval(
  () => {
    gw.sweepAll().catch(() => log("sweep_error"));
  },
  60_000 + Math.floor(Math.random() * 5_000),
);

const outboxTimer = setInterval(() => {
  gw.deliver().catch(() => log("outbox_error"));
}, 10_000);

// Metrics on their own listener (default 127.0.0.1:9464): never on the public port.
const [mHost, mPort] = (() => {
  const i = config.metricsAddr.lastIndexOf(":");
  return [config.metricsAddr.slice(0, i), Number(config.metricsAddr.slice(i + 1))] as const;
})();
const metricsServer = serve(
  {
    fetch: (req) =>
      new URL(req.url).pathname === "/metrics"
        ? new Response(gw.metrics.render(), {
            headers: { "content-type": "text/plain; version=0.0.4" },
          })
        : new Response(null, { status: 404 }),
    port: mPort,
    hostname: mHost,
  },
  () => log("metrics_listening", { addr: config.metricsAddr }),
);

function shutdown(): void {
  clearInterval(timer);
  clearInterval(outboxTimer);
  metricsServer.close();
  server.close(() => {
    gw.store.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
