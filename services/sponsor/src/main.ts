#!/usr/bin/env node
// The sponsor process. Its key comes from a keystore file whose passphrase is a mounted secret file (never a tty, never a
// mnemonic in the environment). Nothing here sends QOR; it only grants and revokes fee allowances.
import { randomBytes } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { fromBech32 } from "@cosmjs/encoding";
import { serve } from "@hono/node-server";
import { ViemChainReader } from "@liro/chain-reader";
import { restRotationTime } from "@liro/receipt-check";
import { ConfigError, RelayAlertSink, read, systemClock } from "@liro/service-kit";
import * as signer from "@liro/signer";
import { SignerChainPort, type SignerLib, SignerTxPort } from "./adapters.js";
import { type AnchorSignerLib, SignerAnchorTx } from "./anchor-tx.js";
import { AnonAdmission } from "./anon-admission.js";
import { BudgetAlerts } from "./budget-alerts.js";
import { parseSponsorConfig } from "./config.js";
import { EnvelopePrecheck } from "./precheck.js";
import { createSponsor } from "./sponsor.js";

const log = (event: string, fields: Record<string, string | number> = {}): void => {
  process.stdout.write(`${JSON.stringify({ t: new Date().toISOString(), event, ...fields })}\n`);
};
const fail = (m: string): never => {
  process.stderr.write(`${m}\n`);
  process.exit(1);
};

async function doctor(): Promise<void> {
  const { render, runDoctor, worst } = await import("./doctor.js");
  const config = parseSponsorConfig(process.env);
  const verifyChain = config.anchor
    ? async () => {
        const a = config.anchor as NonNullable<typeof config.anchor>;
        await new ViemChainReader({
          rpcUrls: a.rpcUrls,
          address: a.roomsAddress as `0x${string}`,
          expectedChainId: a.evmChainId,
          codeHashes: a.codeHashes,
        }).verifyIdentity();
      }
    : undefined;
  const checks = await runDoctor(process.env, { verifyChain });
  process.stdout.write(`${render(checks)}\n`);
  process.exit(worst(checks) === "fail" ? 1 : 0);
}

async function start(): Promise<void> {
  if (process.argv[2] === "doctor") return doctor();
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
  let anchoring: Parameters<typeof createSponsor>[0]["anchor"];
  if (config.anchor) {
    const a = config.anchor;
    const reader = new ViemChainReader({
      rpcUrls: a.rpcUrls,
      address: a.roomsAddress as `0x${string}`,
      expectedChainId: a.evmChainId,
      codeHashes: a.codeHashes,
    });
    // never anchor on a chain or contract that is not the pinned one
    await reader.verifyIdentity();
    const evmOf = (account: string): string =>
      `0x${Buffer.from(fromBech32(account, 90).data).toString("hex")}`;
    const tx = new SignerAnchorTx({
      lib: signer as unknown as AnchorSignerLib,
      net,
      key,
      contract: a.roomsAddress as `0x${string}`,
      codeHashes: a.codeHashes,
      anchoredHash: (room, doc, epoch) => reader.getAnchoredHash(room, doc, Number(epoch)),
    });
    const anon = new AnonAdmission(randomBytes(32), a.anonPowBits, systemClock);
    anchoring = {
      anon,
      relayerAddress: key.evmAddress,
      check: new EnvelopePrecheck({
        admitAnonymous: (body, client) => anon.admit(body, client),
        releaseAnonymous: (body) => anon.release(body),
        ...(a.voucherIssuers ? { voucherIssuers: new Set(a.voucherIssuers) } : {}),
        voucherOpen: a.voucherOpen,
        chain: reader,
        expected: { chainId: net.chainId, evmChainId: a.evmChainId, contract: a.roomsAddress },
        relayer: key.evmAddress,
        signerKey: async (account) => {
          const s = await signer.readKeyState(net, account);
          return s.pqc.registered ? (s.pqc.publicKey ?? null) : null;
        },
        evmOf,
      }),
      tx,
      receipts: a.receipts
        ? {
            chain: {
              getRoomFlags: (r) => reader.getRoomFlags(r),
              roleOf: (r, a) => reader.roleOf(r, a),
              getDocument: (r, d) => reader.getDocument(r, d),
              getAnchoredHash: (r, d, e) => reader.getAnchoredHash(r, d, e),
            },
            lookup: reader,
            rotationTime: restRotationTime(net.rest, signer.safeFetch),
            tx,
            relayer: key.evmAddress,
            accountKey: async (account) => {
              const s = await signer.readKeyState(net, account);
              return s.pqc.registered ? (s.pqc.publicKey ?? null) : null;
            },
            settings: {
              intervalSeconds: a.receipts.intervalSeconds,
              maxPerDay: a.receipts.maxPerDay,
              retentionDays: a.receipts.retentionDays,
              requestsPerHour: a.receipts.requestsPerHour,
            },
          }
        : undefined,
      settings: {
        maxBatch: a.maxBatch,
        maxQueued: a.maxQueued,
        maxQueueAge: a.maxQueueAge,
        maxPerDay: a.maxPerDay,
        perClientPerDay: a.perClientPerDay,
        maxSpendPerDayUqor: a.maxSpendPerDayUqor,
        voucherIssuerPerDay: a.voucherIssuerPerDay,
        voucherOpenPerDay: a.voucherOpenPerDay,
      },
    };
    log("anchoring_enabled", { contract: a.roomsAddress, chainId: a.evmChainId });
  }
  const sponsor = createSponsor({
    config,
    chain: new SignerChainPort({ lib, net, granter }),
    tx: new SignerTxPort({ lib, net, key, granter }),
    granterAddress: granter,
    anchor: anchoring,
    log,
  });

  const server = serve(
    { fetch: sponsor.app.fetch, port: config.port, hostname: config.host },
    (i) => log("listening", { port: i.port, profile: config.profile }),
  );
  const timer = setInterval(() => {
    sponsor.receipts?.sweep();
    sponsor.onboard.sweep().catch(() => log("sweep_error"));
  }, 60_000);
  const m = sponsor.metrics;
  m.describe("liro_sponsor_anchor_queued", "gauge", "Anchor ops waiting or in flight");
  m.describe(
    "liro_sponsor_anchor_spent_uqor",
    "gauge",
    "Fees spent on anchoring today (UTC), uqor",
  );
  m.describe("liro_sponsor_anchor_budget_ratio", "gauge", "Share of today's anchoring budget used");
  m.describe("liro_sponsor_anchor_budget_stopped", "gauge", "1 while the day's budget is used up");
  m.describe(
    "liro_sponsor_receipts_pending",
    "gauge",
    "Access receipts waiting for their batch to be anchored",
  );
  m.describe("liro_sponsor_receipts_total", "counter", "Access receipts anchored or given up on");
  m.describe("liro_sponsor_anchor_ops_total", "counter", "Anchor ops finished, by outcome");
  const budgetAlerts = config.alerts
    ? new BudgetAlerts({
        sink: new RelayAlertSink(config.alerts.url, config.alerts.secret, {
          allowHttp: config.profile === "dev",
        }),
        ...(sponsor.anchorStore
          ? {
              told: {
                has: (d: number, l: string) => sponsor.anchorStore?.toldHas(d, l) ?? false,
                mark: (d: number, l: string) => sponsor.anchorStore?.toldMark(d, l),
              },
            }
          : {}),
        log,
      })
    : undefined;
  const anchorTimer = sponsor.anchor
    ? setInterval(() => {
        sponsor.anchor
          ?.drain()
          .then((t) => {
            if (t.included > 0)
              m.inc("liro_sponsor_anchor_ops_total", { outcome: "included" }, t.included);
            if (t.failed > 0)
              m.inc("liro_sponsor_anchor_ops_total", { outcome: "failed" }, t.failed);
          })
          .catch(() => log("anchor_drain_error"))
          // one writer: receipts are anchored after the queue has been drained, never at the same time
          .then(() => sponsor.receipts?.flush())
          .then((t) => {
            if (t && t.anchored > 0)
              m.inc("liro_sponsor_receipts_total", { outcome: "anchored" }, t.anchored);
            if (t && t.failed > 0)
              m.inc("liro_sponsor_receipts_total", { outcome: "failed" }, t.failed);
          })
          .catch(() => log("receipts_flush_error"))
          .finally(() => {
            if (sponsor.receipts)
              m.set("liro_sponsor_receipts_pending", sponsor.receipts.stats().pending);
            const b = sponsor.anchor?.budget();
            if (!b) return;
            void budgetAlerts?.check(b);
            m.set("liro_sponsor_anchor_queued", b.queued);
            m.set("liro_sponsor_anchor_spent_uqor", b.spentUqor);
            m.set("liro_sponsor_anchor_budget_ratio", b.ratio);
            m.set("liro_sponsor_anchor_budget_stopped", b.stopped ? 1 : 0);
          });
      }, 10_000)
    : undefined;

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
    if (anchorTimer) clearInterval(anchorTimer);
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
