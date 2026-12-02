// Wires the sponsor's parts together. Used by main.ts and by tests (with fake ports and an in-memory store).
import { type Clock, Metrics, systemClock } from "@liro/service-kit";
import { createSponsorApp } from "./app.js";
import type { SponsorConfig } from "./config.js";
import { OnboardService } from "./onboard.js";
import type { ChainPort, TxPort } from "./ports.js";
import { SponsorStore } from "./store.js";

export interface SponsorParts {
  config: SponsorConfig;
  chain: ChainPort;
  tx: TxPort;
  /** The sponsor's own account (the fee granter a client sets). */
  granterAddress: string;
  store?: SponsorStore;
  clock?: Clock;
  secret?: Buffer;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export function createSponsor(p: SponsorParts) {
  const clock = p.clock ?? systemClock;
  const store = p.store ?? new SponsorStore(`${p.config.dataDir}/sponsor.sqlite`);
  const metrics = new Metrics();
  const onboard = new OnboardService({
    store,
    chain: p.chain,
    tx: p.tx,
    clock,
    config: p.config,
    secret: p.secret,
    log: p.log,
  });
  const app = createSponsorApp({
    onboard,
    config: p.config,
    granterAddress: p.granterAddress,
    metrics,
    log: p.log,
  });
  return { app, onboard, store, metrics };
}
