import { join } from "node:path";
import { type Clock, Metrics, systemClock } from "@liro/service-kit";
import type { Context } from "hono";
import { createRelayApp } from "./app.js";
import type { RelayConfig } from "./config.js";
import { type AccountKeys, Directory } from "./directory.js";
import { FileMailer, type Mailer } from "./mail.js";
import { type OrderLookup, PayBox } from "./paybox.js";
import { type DocLookup, HttpDocLookup, RelayService } from "./service.js";
import { RelayStore } from "./store.js";

export interface RelayOverrides {
  clock?: Clock;
  store?: RelayStore;
  mailer?: Mailer;
  lookup?: DocLookup;
  /** Where an account's registered key comes from; absent means publishing to the directory is refused. */
  accountKeys?: AccountKeys;
  /** Checks a posted request's order on chain; absent: the mailbox limits are the only control on junk. */
  orders?: OrderLookup;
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
  const directory = new Directory({
    store,
    keys: o.accountKeys,
    clock,
    chainId: config.directory.chainId,
    maxEntries: config.directory.maxEntries,
    putsPerHour: config.directory.putsPerHour,
    aggregateMultiplier: config.limits.aggregateMultiplier,
    getsPerHour: config.directory.getsPerHour,
    newEntriesPerHour: config.directory.newEntriesPerHour,
    emailSalt: config.directory.emailSalt,
    emailLookupsPerHour: config.directory.emailLookupsPerHour,
  });
  const payBox =
    config.pay.enabled && o.accountKeys
      ? new PayBox({
          store,
          keys: o.accountKeys,
          clock,
          secret: config.secret,
          orders: o.orders,
          config: { ...config.pay, aggregateMultiplier: config.limits.aggregateMultiplier },
        })
      : undefined;
  const app = createRelayApp({
    payBox,
    ready: () => store.ping(),
    service,
    directory,
    config,
    metrics,
    peerAddress: o.peerAddress,
    log: o.log,
  });
  return { app, service, directory, payBox, store, metrics, clock };
}
