// Wires the sponsor's parts together. Used by main.ts and by tests (with fake ports and an in-memory store).
import { type Clock, Metrics, systemClock } from "@liro/service-kit";
import {
  type AnchorPrecheck,
  AnchorService,
  type AnchorSettings,
  AnchorStore,
  type AnchorTxPort,
} from "./anchor.js";
import type { AnonAdmission } from "./anon-admission.js";
import { createSponsorApp } from "./app.js";
import type { SponsorConfig } from "./config.js";
import { OnboardService } from "./onboard.js";
import type { ChainPort, TxPort } from "./ports.js";
import {
  type ReceiptDeps,
  ReceiptService,
  type ReceiptSettings,
  ReceiptStore,
  type ReceiptTxPort,
} from "./receipts.js";
import { SponsorStore } from "./store.js";

export interface SponsorParts {
  config: SponsorConfig;
  chain: ChainPort;
  tx: TxPort;
  /** The sponsor's own account (the fee granter a client sets). */
  granterAddress: string;
  /** When given, the sponsor also anchors manifests (needs the RELAYER role on the rooms it serves). */
  anchor?: {
    check: AnchorPrecheck;
    tx: AnchorTxPort;
    settings?: Partial<AnchorSettings>;
    store?: AnchorStore;
    onIncluded?: ConstructorParameters<typeof AnchorService>[0]["onIncluded"];
    /** For /v1/config and the anonymous-drop challenge. */
    anon?: AnonAdmission;
    relayerAddress?: string;
    /** Access receipts: checked on intake, anchored hourly with the same account and the same day's fee budget. */
    receipts?: {
      chain: ReceiptDeps["chain"];
      lookup: ReceiptDeps["lookup"];
      rotationTime?: ReceiptDeps["rotationTime"];
      tx: ReceiptTxPort;
      relayer: string;
      accountKey(account: string): Promise<Uint8Array | null>;
      settings?: Partial<ReceiptSettings>;
      store?: ReceiptStore;
    };
  };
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
  const anchorStore = p.anchor
    ? (p.anchor.store ?? new AnchorStore(`${p.config.dataDir}/anchors.sqlite`))
    : undefined;
  const anchor =
    p.anchor && anchorStore
      ? new AnchorService({
          store: anchorStore,
          check: p.anchor.check,
          tx: p.anchor.tx,
          clock,
          settings: p.anchor.settings,
          onIncluded: p.anchor.onIncluded,
          log: p.log,
        })
      : undefined;
  const receiptStore =
    p.anchor?.receipts && anchor
      ? (p.anchor.receipts.store ?? new ReceiptStore(`${p.config.dataDir}/receipts.sqlite`))
      : undefined;
  const receipts =
    p.anchor?.receipts && anchor && receiptStore
      ? new ReceiptService({
          store: receiptStore,
          chain: p.anchor.receipts.chain,
          lookup: p.anchor.receipts.lookup,
          rotationTime: p.anchor.receipts.rotationTime,
          tx: p.anchor.receipts.tx,
          spend: { stopped: () => anchor.budget().stopped, record: (f) => anchor.bookSpend(f) },
          clock,
          relayer: p.anchor.receipts.relayer,
          accountKey: p.anchor.receipts.accountKey,
          settings: p.anchor.receipts.settings,
          log: p.log,
        })
      : undefined;
  const app = createSponsorApp({
    onboard,
    anchor,
    receipts,
    anon: p.anchor?.anon,
    anchorInfo:
      p.anchor && p.config.anchor
        ? {
            relayerAddress: p.anchor.relayerAddress ?? "",
            maxPerDay: p.anchor.settings?.maxPerDay ?? p.config.anchor.maxPerDay,
            perClientPerDay: p.anchor.settings?.perClientPerDay ?? p.config.anchor.perClientPerDay,
            maxQueued: p.anchor.settings?.maxQueued ?? p.config.anchor.maxQueued,
          }
        : undefined,
    config: p.config,
    granterAddress: p.granterAddress,
    metrics,
    ready: () => {
      store.ping();
      anchorStore?.ping();
      receiptStore?.ping();
    },
    log: p.log,
  });
  return { app, onboard, anchor, receipts, store, anchorStore, receiptStore, metrics };
}
