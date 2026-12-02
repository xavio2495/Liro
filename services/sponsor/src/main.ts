#!/usr/bin/env node
// The sponsor process. Its key comes from a keystore file whose passphrase is a mounted secret file (never a tty, never a
// mnemonic in the environment). Nothing here sends QOR; it only grants and revokes fee allowances.
import { readFileSync, statSync } from "node:fs";
import { serve } from "@hono/node-server";
import { ConfigError, read } from "@liro/service-kit";
import * as signer from "@liro/signer";
import { SignerChainPort, type SignerLib, SignerTxPort } from "./adapters.js";
import { parseSponsorConfig } from "./config.js";
import { createSponsor } from "./sponsor.js";

const log = (event: string, fields: Record<string, string | number> = {}): void => {
  process.stdout.write(`${JSON.stringify({ t: new Date().toISOString(), event, ...fields })}\n`);
};
const fail = (m: string): never => {
  process.stderr.write(`${m}\n`);
  process.exit(1);
};

async function start(): Promise<void> {
  const config = parseSponsorConfig(process.env);
  const keystorePath = read(process.env, "SPONSOR_KEYSTORE");
  const passFile = read(process.env, "SPONSOR_PASSPHRASE_FILE");
  if (!keystorePath || !passFile) {
    throw new ConfigError("SPONSOR_KEYSTORE and SPONSOR_PASSPHRASE_FILE are required");
  }
  if (config.profile === "production" && statSync(passFile).mode & 0o077) {
    throw new ConfigError("SPONSOR_PASSPHRASE_FILE must not be readable by group or others");
  }
  const net = signer.networkFromEnv(process.env);
  const key = await signer.unlockKey({
    path: keystorePath,
    passphrase: async () => readFileSync(passFile, "utf8").replace(/\r?\n$/, ""),
  });
  const pinned = read(process.env, "SPONSOR_ADDRESS");
  const granter = pinned ?? key.address;
  const lib = signer as unknown as SignerLib;
  const sponsor = createSponsor({
    config,
    chain: new SignerChainPort({ lib, net, granter }),
    tx: new SignerTxPort({ lib, net, key, granter }),
    granterAddress: granter,
    log,
  });

  const server = serve(
    { fetch: sponsor.app.fetch, port: config.port, hostname: config.host },
    (i) => log("listening", { port: i.port, profile: config.profile }),
  );
  const timer = setInterval(() => {
    sponsor.onboard.sweep().catch(() => log("sweep_error"));
  }, 60_000);

  const i = config.metricsAddr.lastIndexOf(":");
  const metricsServer = serve(
    {
      fetch: (req) =>
        new URL(req.url).pathname === "/metrics"
          ? new Response(sponsor.metrics.render(), {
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
    key.lock();
    metricsServer.close();
    server.close(() => {
      sponsor.store.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

start().catch((e) => {
  fail(
    e instanceof ConfigError || (e instanceof Error && e.name === "SignerError")
      ? e.message
      : "the sponsor could not start",
  );
});
