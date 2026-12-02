#!/usr/bin/env node
import { serve } from "@hono/node-server";
import { ConfigError } from "@liro/service-kit";
import { restAccountKeys } from "./account-keys.js";
import { parseRelayConfig } from "./config.js";
import { createRelay } from "./relay.js";

const log = (event: string, fields: Record<string, string | number> = {}): void => {
  process.stdout.write(`${JSON.stringify({ t: new Date().toISOString(), event, ...fields })}\n`);
};

// The operator's commands: `liro-relay takedown|restore|reports|audit-verify|transparency ...` (no server is started)
const COMMANDS = ["takedown", "restore", "reports", "audit-verify", "transparency"];
if (COMMANDS.includes(process.argv[2] ?? "")) {
  const { runCommand } = await import("./commands.js");
  process.exit(await runCommand(process.argv.slice(2), process.env));
}

let config: ReturnType<typeof parseRelayConfig>;
try {
  config = parseRelayConfig(process.env);
} catch (e) {
  process.stderr.write(`${e instanceof ConfigError ? e.message : "invalid configuration"}\n`);
  process.exit(1);
}

const relay = createRelay(config, {
  log,
  // without a chain endpoint the directory can be read but not published to
  ...(config.directory.rest ? { accountKeys: restAccountKeys(config.directory.rest) } : {}),
});
const server = serve(
  { fetch: relay.app.fetch, port: config.port, hostname: config.host },
  (info) => {
    log("listening", { port: info.port, profile: config.profile });
  },
);
const timer = setInterval(() => {
  relay.service.flush().catch(() => log("flush_error"));
  try {
    relay.payBox?.purge();
  } catch {
    log("pay_purge_error");
  }
  // entries whose card has expired are removed (a cheap delete on an index)
  try {
    relay.directory.purge();
  } catch {
    log("directory_purge_error");
  }
}, 30_000);

const [mHost, mPort] = (() => {
  const i = config.metricsAddr.lastIndexOf(":");
  return [config.metricsAddr.slice(0, i), Number(config.metricsAddr.slice(i + 1))] as const;
})();
const metricsServer = serve(
  {
    fetch: (req) =>
      new URL(req.url).pathname === "/metrics"
        ? new Response(relay.metrics.render(), {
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
  metricsServer.close();
  server.close(() => {
    relay.store.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
