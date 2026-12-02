#!/usr/bin/env node
// Process entry: env → config → gateway → HTTP server plus the sweeper. Exits non-zero on a bad configuration.
import { serve } from "@hono/node-server";
import { ViemChainReader } from "@liro/chain-reader";
import { safeMessage } from "@liro/service-kit";
import { createAdminApp } from "./admin.js";
import { openBackend } from "./backend.js";
import { ConfigError, parseConfig } from "./config.js";
import { createGateway } from "./gateway.js";
import { createOpsApp } from "./ops.js";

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

if (process.argv[2] === "doctor") {
  // `doctor` talks to the configured storage (for S3 that is the real provider) and writes one small probe object.
  const { mkdirSync } = await import("node:fs");
  const { configWarnings, probeDataDir, probeStorage, render, worst } = await import("./doctor.js");
  mkdirSync(config.dataDir, { recursive: true });
  const g = createGateway(config, { log: () => {} });
  const origin = config.allowedOrigins[0];
  const send = async (
    req: import("./api.js").PresignedRequest,
    body?: Uint8Array,
    extra: Record<string, string> = {},
  ) => {
    const headers = new Headers({ ...req.headers, ...extra });
    if (body && !headers.has("content-length")) headers.set("content-length", String(body.length));
    const r = new Request(req.url, { method: req.method, headers, body: body as never });
    // the fs adapter's links point at this gateway: answer them in process; S3 links go to the provider
    return config.storage.kind === "fs" ? g.app.fetch(r) : fetch(r);
  };
  const checks = [
    ...configWarnings(config, { chainConfigured: config.chain !== null, hashFunction: false }),
    await probeDataDir(config.dataDir),
    ...(await probeStorage(g.storage, send, origin ? { origin } : {})),
  ];
  process.stdout.write(`${render(checks)}\n`);
  g.store.close();
  process.exit(worst(checks) === "fail" ? 1 : 0);
}

let chainReader: ViemChainReader | undefined;
if (config.chain) {
  chainReader = new ViemChainReader({
    rpcUrls: config.chain.rpcUrls,
    address: config.chain.roomsAddress as `0x${string}`,
    ...(config.chain.chainId ? { expectedChainId: config.chain.chainId } : {}),
    codeHashes: config.chain.codeHashes,
  });
  try {
    await chainReader.verifyIdentity();
    log("chain_verified", { chainId: config.chain.chainId ?? 0 });
  } catch (e) {
    process.stderr.write(`${safeMessage(e, 300, "chain check failed")}\n`);
    process.exit(1); // never serve against a chain or contract that is not the pinned one
  }
}
const backend = await openBackend(config);
const gw = createGateway(config, {
  log,
  ...(chainReader ? { chain: chainReader } : {}),
  ...(backend.store ? { store: backend.store } : {}),
  ...(backend.limiter ? { limiter: backend.limiter } : {}),
  ...(backend.once ? { once: backend.once } : {}),
});

// The ops door: the same image, not public (internal ingress and an IAM invoker on Cloud Run). The scheduler's tick and the
// operator's takedown come in here; no blob is served.
if (process.argv[2] === "ops") {
  const ops = createOpsApp({ gw, adminSecret: config.admin?.secret ?? null, clock: gw.clock, log });
  const opsServer = serve({ fetch: ops.fetch, port: config.port, hostname: config.host }, () =>
    log("ops_listening", { port: config.port }),
  );
  const stop = (): void => {
    opsServer.close(() => {
      gw.store.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
} else {
  await startPublic();
}

async function startPublic(): Promise<void> {
  const server = serve(
    { fetch: gw.app.fetch, port: config.port, hostname: config.host },
    (info) => {
      log("listening", { port: info.port, storage: config.storage.kind, profile: config.profile });
    },
  );

  const timers = config.background === "timers"; // otherwise an external scheduler calls the ops service
  if (timers) void gw.service.runVerifier();
  const timer = !timers
    ? undefined
    : setInterval(
        () => {
          gw.sweepAll().catch(() => log("sweep_error"));
        },
        60_000 + Math.floor(Math.random() * 5_000),
      );

  const forwardTimer =
    gw.receiptForwarder && timers
      ? setInterval(
          () => {
            gw.receiptForwarder?.flush().catch(() => log("receipt_forward_error"));
          },
          (config.receiptForward?.intervalSeconds ?? 120) * 1000,
        )
      : undefined;

  // The operator's takedown listener: private (a loopback or internal address), never the public port.
  const adminServer = config.admin
    ? (() => {
        const i = config.admin.addr.lastIndexOf(":");
        return serve(
          {
            fetch: createAdminApp({
              store: gw.store,
              secret: config.admin.secret,
              clock: gw.clock,
              log,
            }).fetch,
            port: Number(config.admin.addr.slice(i + 1)),
            hostname: config.admin.addr.slice(0, i),
          },
          () => log("admin_listening", { addr: config.admin?.addr ?? "" }),
        );
      })()
    : undefined;

  const outboxTimer = timers
    ? setInterval(() => {
        gw.deliver().catch(() => log("outbox_error"));
      }, 10_000)
    : undefined;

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
    if (timer) clearInterval(timer);
    if (outboxTimer) clearInterval(outboxTimer);
    adminServer?.close();
    if (forwardTimer) clearInterval(forwardTimer);
    metricsServer.close();
    server.close(() => {
      gw.store.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  }
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}
