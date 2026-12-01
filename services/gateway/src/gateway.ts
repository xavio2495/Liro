// Wires config, store, storage, service and app. Used by main.ts and by tests.
import { join } from "node:path";
import { createApp } from "./app.js";
import { type Clock, systemClock } from "./clock.js";
import type { Config } from "./config.js";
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
  const service = new GatewayService({
    store,
    storage,
    clock,
    config,
    policy: o.policy,
    roomPolicy: o.roomPolicy,
    sizePolicy: o.sizePolicy,
    log: o.log,
  });
  const app = createApp({ service, storage, config, log: o.log });
  return { app, service, store, storage, clock };
}
