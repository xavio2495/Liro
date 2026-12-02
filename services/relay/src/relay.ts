import { join } from "node:path";
import { type Clock, Metrics, systemClock } from "@liro/service-kit";
import type { Context } from "hono";
import { createRelayApp } from "./app.js";
import type { RelayConfig } from "./config.js";
import { FileMailer, type Mailer } from "./mail.js";
import { type DocLookup, HttpDocLookup, RelayService } from "./service.js";
import { RelayStore } from "./store.js";

export interface RelayOverrides {
  clock?: Clock;
  store?: RelayStore;
  mailer?: Mailer;
  lookup?: DocLookup;
  fetch?: typeof fetch;
  peerAddress?: (c: Context) => string | undefined;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export function createRelay(config: RelayConfig, o: RelayOverrides = {}) {
  const clock = o.clock ?? systemClock;
  const store = o.store ?? new RelayStore(join(config.dataDir, "relay.sqlite"));
  const mailer = o.mailer ?? new FileMailer(config.mail.dir, config.mail.from);
  const lookup =
    o.lookup ?? (config.gatewayUrl ? new HttpDocLookup(config.gatewayUrl, o.fetch) : undefined);
  const metrics = new Metrics();
  const service = new RelayService({ store, mailer, clock, config, lookup, log: o.log });
  const app = createRelayApp({ service, config, metrics, peerAddress: o.peerAddress, log: o.log });
  return { app, service, store, metrics, clock };
}
