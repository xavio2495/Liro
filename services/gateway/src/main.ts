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
const server = serve({ fetch: gw.app.fetch, port: config.port, hostname: config.host }, (info) => {
  log("listening", { port: info.port, storage: config.storage.kind, profile: config.profile });
});

void gw.service.runVerifier();
const timer = setInterval(
  () => {
    gw.service.sweep().catch(() => log("sweep_error"));
  },
  60_000 + Math.floor(Math.random() * 5_000),
);

function shutdown(): void {
  clearInterval(timer);
  server.close(() => {
    gw.store.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
