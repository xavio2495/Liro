// Wires config, store, storage, service and app. Used by main.ts and by tests.
import { join } from "node:path";
import { AbuseGuard } from "./abuse.js";
import { createApp } from "./app.js";
import { type ChainReader, StubChainReader } from "./chain.js";
import { type Clock, systemClock } from "./clock.js";
import type { Config } from "./config.js";
import { DocService } from "./docs.js";
import type { AccessPolicy, RoomPolicy } from "./policy.js";
import { GatewayService, type Log } from "./service.js";
import { FsStorage, loadOrCreateFsKey } from "./storage/fs.js";
import { S3Storage } from "./storage/s3.js";
import type { BlobStorage } from "./storage/types.js";
import type { BlobRole } from "./store.js";
import { type GatewayStore, SqliteStore } from "./store.js";

export interface GatewayOverrides {
  clock?: Clock;
  store?: GatewayStore;
  storage?: BlobStorage;
  policy?: AccessPolicy;
  roomPolicy?: RoomPolicy;
  sizePolicy?: (role: BlobRole, size: number) => boolean;
  log?: Log;
  fetch?: typeof fetch;
  chain?: ChainReader;
  /** Test hook: the caller's socket address. */
  peerAddress?: (c: import("hono").Context) => string | undefined;
  /** `manifestHashOf` from @liro/envelope. */
  manifestHashOf?: (envelope: Uint8Array) => string;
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
  const guard = new AbuseGuard(config.abuse, store, clock, o.log);
  const service = new GatewayService({
    store,
    storage,
    clock,
    config,
    policy: o.policy,
    roomPolicy: o.roomPolicy,
    guard,
    sizePolicy: o.sizePolicy,
    log: o.log,
  });
  const chain = o.chain ?? new StubChainReader();
  const docs = new DocService({
    store,
    storage,
    chain,
    clock,
    config,
    manifestHashOf: o.manifestHashOf,
    log: o.log,
  });
  const app = createApp({
    service,
    docs,
    guard,
    storage,
    config,
    log: o.log,
    peerAddress: o.peerAddress,
  });
  /** One background pass: blob expiry and reminders, then document anchoring. */
  const sweepAll = async () => {
    const blobs = await service.sweep();
    const documents = await docs.reconcile();
    guard.gc();
    return { blobs, documents };
  };
  return { app, service, docs, store, storage, clock, chain, sweepAll };
}
