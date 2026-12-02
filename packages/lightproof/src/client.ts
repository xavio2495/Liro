/**
 * The light client as an application uses it: one call builds a header chain and a reader from a network profile's
 * checkpoint and an RPC endpoint, and `trustReport` turns any verified result into the sentence a screen shows. The
 * two labels are the honest ones: either an answer was checked against block headers, or it is what a gateway said.
 */
import {
  type Checkpoint,
  DEFAULT_TRUSTING_PERIOD_MS,
  type LightBlockSource,
  TrustedHeaderChain,
} from "./chain.js";
import { nativeCommitVerifier } from "./cometbft.js";
import type { CommitVerifier } from "./commit.js";
import type { HeaderWarning } from "./header.js";
import {
  type CheckpointStore,
  chooseCheckpoint,
  type PinnedCheckpoint,
  saveProgress,
} from "./persist.js";
import { LightReader, type Verified } from "./reader.js";
import { type ProofSource, rpcLightBlockSource, rpcProofSource } from "./source.js";

export interface LightClientOptions {
  chainId: string;
  checkpoint: Checkpoint;
  /** CometBFT RPC base URL: where headers, validator sets and store proofs come from (untrusted) */
  cometRpc: string;
  /** EVM JSON-RPC base URL: when given, several storage words are proven in one request (`eth_getProof`) */
  evmRpc?: string;
  /** seconds a verified header stays trusted (the profile's trustingPeriodSeconds; default 14 days) */
  trustingPeriodSeconds?: number;
  /**
   * Independent nodes to cross-check every verified header against, e.g. a node the user runs. Without one, a single
   * operator answers everything: that is an open limit, and the report says so.
   */
  witnessRpcs?: readonly string[];
  verifier?: CommitVerifier;
  /** keeps the newest verified header between visits (IndexedDB in the web app); see `persist.ts` */
  store?: CheckpointStore;
  fetch?: typeof fetch;
  now?: () => number;
}

export interface LightClient {
  /** where the client started: the pin, or the newest header verified on an earlier visit */
  startedFrom: "pinned" | "stored";
  /** keep the newest verified header (call after reads; cheap, and a no-op when there is nothing newer) */
  persist(): Promise<boolean>;
  chain: TrustedHeaderChain;
  reader: LightReader;
  /** the state height to read at: far enough behind the tip that the header after it and its validators exist */
  latestStateHeight(): Promise<number>;
  /** how many independent witnesses cross-check the headers */
  witnessCount: number;
}

/**
 * Build the client. With a `store`, it starts from the header a previous visit verified when that is still inside the
 * trusting period and newer than the pin; otherwise from the pin.
 */
export async function openLightClient(
  o: Omit<LightClientOptions, "checkpoint"> & { checkpoint: PinnedCheckpoint },
): Promise<LightClient> {
  const periodMs = (o.trustingPeriodSeconds ?? DEFAULT_TRUSTING_PERIOD_MS / 1000) * 1000;
  const stored = o.store ? await o.store.load(o.chainId).catch(() => undefined) : undefined;
  const nowMs = (o.now ?? Date.now)();
  const picked = chooseCheckpoint(o.checkpoint, stored, nowMs, periodMs);
  return createLightClient({ ...o, checkpoint: picked.checkpoint }, picked.from);
}

export function createLightClient(
  o: LightClientOptions,
  startedFrom: "pinned" | "stored" = "pinned",
): LightClient {
  const rpc = { cometRpc: o.cometRpc, ...(o.fetch ? { fetch: o.fetch } : {}) };
  const source: LightBlockSource = rpcLightBlockSource(rpc);
  const witnesses = (o.witnessRpcs ?? []).map((cometRpc) =>
    rpcLightBlockSource({ cometRpc, ...(o.fetch ? { fetch: o.fetch } : {}) }),
  );
  const proofs: ProofSource = rpcProofSource({ ...rpc, ...(o.evmRpc ? { evmRpc: o.evmRpc } : {}) });
  const chain = new TrustedHeaderChain({
    checkpoint: o.checkpoint,
    verifier: o.verifier ?? nativeCommitVerifier,
    source,
    witnesses,
    ...(o.trustingPeriodSeconds !== undefined
      ? { trustingPeriodMs: o.trustingPeriodSeconds * 1000 }
      : {}),
    ...(o.now ? { now: o.now } : {}),
  });
  const reader = new LightReader({ chainId: o.chainId, headers: chain, proofs });
  return {
    startedFrom,
    persist: async () => (o.store ? saveProgress(chain, o.store) : false),
    chain,
    reader,
    witnessCount: witnesses.length,
    latestStateHeight: async () => (await source.latestHeight()) - 2,
  };
}

export type ReportLevel = "verified-against-block-headers" | "trusted-the-gateway";

export interface TrustReport {
  level: ReportLevel;
  /** one line for the screen */
  summary: string;
  /** what the verification does not cover, for "Show proof" */
  caveats: string[];
  warnings: string[];
}

const CAVEATS: readonly string[] = [
  "Block headers are signed by the validators with classical Ed25519 keys: this is not post-quantum.",
  "The pinned checkpoint is taken on trust, and goes stale after the trusting period.",
  "Events and logs are not in a block header: only state (contract storage, code hash, registered keys) is verified.",
];

const OPEN_WITNESS =
  "No independent witness is configured: one public operator serves the endpoints, so a node that is wrong and consistent would not be noticed. Run your own node and configure it as a witness to cross-check.";

function warningText(w: HeaderWarning): string {
  if (w.kind === "invalid-signatures") {
    return `${w.count} invalid signature(s) in the commit of block ${w.height}: the quorum held, but the source sent a bad signature.`;
  }
  if (w.kind === "unknown-validators") {
    return `${w.count} signature(s) from validators outside the set at block ${w.height}.`;
  }
  return `A configured witness did not answer for block ${w.height}: the cross-check did not run against it.`;
}

/** The honest description of a verified read. */
export function trustReport(
  v: Pick<Verified<unknown>, "stateHeight" | "warnings" | "blockTime">,
  witnessCount = 0,
): TrustReport {
  const when = v.blockTime ? ` (block time ${v.blockTime})` : "";
  const caveats = [...CAVEATS];
  if (witnessCount === 0) caveats.push(OPEN_WITNESS);
  return {
    level: "verified-against-block-headers",
    summary: `Verified against block headers at height ${v.stateHeight + 1}${when}; more than two thirds of the validators' voting power signed them.`,
    caveats,
    warnings: v.warnings.map(warningText),
  };
}

/** What to show when no light client ran. It must not look like verification. */
export function gatewayReport(): TrustReport {
  return {
    level: "trusted-the-gateway",
    summary:
      "Not verified: this is what the gateway reported. Nothing was checked against block headers.",
    caveats: [
      "A compromised or mistaken gateway can serve any answer, including a forged record or key.",
    ],
    warnings: [],
  };
}
