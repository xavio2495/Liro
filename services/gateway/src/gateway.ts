// Wires config, store, storage, service and app. Used by main.ts and by tests.
import { join } from "node:path";
import { restAccountKey, restRotationTime } from "@liro/receipt-check";
import {
  type Clock,
  type Limiter,
  MemoryOnce,
  Metrics,
  type Once,
  systemClock,
} from "@liro/service-kit";
import { AbuseGuard } from "./abuse.js";
import { createApp } from "./app.js";
import { type ChainReader, StubChainReader } from "./chain.js";
import { ChainGatedPolicy } from "./chain-policy.js";
import type { Config } from "./config.js";
import { DocService } from "./docs.js";
import { envelopeManifestHash, envelopeSizePolicy } from "./envelope-policy.js";
import { describeGatewayMetrics } from "./gateway-metrics.js";
import { deliverOutbox } from "./outbox.js";
import type { AccessPolicy, RoomPolicy } from "./policy.js";
import { ReceiptForwarder } from "./receipt-forwarder.js";
import { ReceiptGate } from "./receipt-gate.js";
import { GatewayService, type Log } from "./service.js";
import { FsStorage, loadOrCreateFsKey } from "./storage/fs.js";
import { S3Storage } from "./storage/s3.js";
import type { BlobStorage } from "./storage/types.js";
import type { BlobRole } from "./store.js";
import { type GatewayStore, SqliteStore } from "./store.js";
import { VoucherGate } from "./voucher-gate.js";

export interface GatewayOverrides {
  clock?: Clock;
  store?: GatewayStore;
  storage?: BlobStorage;
  policy?: AccessPolicy;
  roomPolicy?: RoomPolicy;
  sizePolicy?: (role: BlobRole, size: number) => boolean;
  log?: Log;
  fetch?: typeof fetch;
  /** Test hook: the fetch used to reach the relay webhook. */
  relayFetch?: typeof fetch;
  chain?: ChainReader;
  /** Test hook: the caller's socket address. */
  peerAddress?: (c: import("hono").Context) => string | undefined;
  /** The envelope hash function; `null` means none at all (registration is then off outside dev). */
  manifestHashOf?: ((envelope: Uint8Array) => string) | null;
  /** Shared counters and single-use marks (Postgres) for a host that scales to zero or runs two copies. Default: this process. */
  limiter?: Limiter;
  once?: Once;
}

export function createGateway(config: Config, o: GatewayOverrides = {}) {
  const clock = o.clock ?? systemClock;
  const store = o.store ?? new SqliteStore(join(config.dataDir, "gateway.sqlite"));
  const storage =
    o.storage ??
    (config.storage.kind === "fs"
      ? new FsStorage({
          root: join(config.dataDir, "blobs-fs"),
          baseUrl: config.publicBaseUrl,
          signingKey: loadOrCreateFsKey(config.dataDir),
          clock,
        })
      : new S3Storage({ ...config.storage, clock, fetch: o.fetch }));
  const metrics = new Metrics();
  describeGatewayMetrics(metrics);
  const once = o.once ?? new MemoryOnce();
  const guard = new AbuseGuard(
    config.abuse,
    store,
    clock,
    o.log,
    config.abuseSecret ? Buffer.from(config.abuseSecret) : undefined,
    { ...(o.limiter ? { limiter: o.limiter } : {}), once },
  );
  const chain = o.chain ?? new StubChainReader();
  // receipts: checked here before a download is minted (needs the chain's REST API for account keys and rotations), then
  // passed on to the sponsor to be batched
  const receipts = config.chainRest
    ? new ReceiptGate({
        accountKey: restAccountKey(config.chainRest, o.fetch),
        rotationTime: restRotationTime(config.chainRest, o.fetch),
        clock,
        once,
      })
    : undefined;
  const voucherGate = config.chainRest
    ? new VoucherGate({
        issuers: config.voucher.issuers ? new Set(config.voucher.issuers) : null,
        issuerBytesPerDay: config.voucher.issuerBytesPerDay,
        openBytesPerDay: config.voucher.openBytesPerDay,
        open: config.voucher.open,
        accountKey: restAccountKey(config.chainRest, o.fetch),
        chain,
        store,
        clock,
      })
    : undefined;
  const receiptForwarder = config.receiptForward
    ? new ReceiptForwarder({
        url: config.receiptForward.url,
        fetchImpl: o.fetch,
        clock,
        log: o.log,
      })
    : undefined;
  const service = new GatewayService({
    store,
    storage,
    clock,
    config,
    voucherGate,
    policy:
      o.policy ??
      (config.accessPolicy === "chain"
        ? new ChainGatedPolicy({
            store,
            storage,
            chain,
            clock,
            receipts,
            forwarder: receiptForwarder,
          })
        : undefined),
    roomPolicy: o.roomPolicy,
    guard,
    metrics,
    sizePolicy: o.sizePolicy ?? envelopeSizePolicy,
    log: o.log,
  });
  const docs = new DocService({
    store,
    storage,
    chain,
    clock,
    config,
    manifestHashOf:
      o.manifestHashOf === null
        ? undefined
        : (o.manifestHashOf ??
          (config.limits.allowUnverifiedDocs ? undefined : envelopeManifestHash)),
    log: o.log,
    metrics,
  });
  const app = createApp({
    service,
    docs,
    guard,
    metrics,
    storage,
    config,
    log: o.log,
    peerAddress: o.peerAddress,
  });
  /** One background pass: blob expiry and reminders, then document anchoring. */
  const sweepAll = async () => {
    const started = Date.now();
    const blobs = await service.sweep();
    const documents = await docs.reconcile();
    await guard.gc();
    metrics.set("liro_gateway_sweep_seconds", (Date.now() - started) / 1000);
    metrics.set("liro_gateway_stored_bytes", await store.totalBytes("drop"), { class: "drop" });
    metrics.set("liro_gateway_stored_bytes", await store.totalBytes("room"), { class: "room" });
    return { blobs, documents };
  };
  /** Pushes pending events to the relay (no-op when no relay is configured). One run at a time: a slow relay cannot make two timers send the same batch. */
  let delivering = false;
  const deliver = async () => {
    if (!config.relayWebhook || delivering) return { delivered: 0, failed: false };
    delivering = true;
    try {
      return await deliverOutbox({
        ...config.relayWebhook,
        gatewayId: config.gatewayId,
        store,
        clock,
        fetch: o.relayFetch,
        metrics,
      });
    } finally {
      delivering = false;
    }
  };
  return {
    app,
    service,
    docs,
    store,
    storage,
    clock,
    chain,
    once,
    sweepAll,
    deliver,
    metrics,
    receiptForwarder,
  };
}
