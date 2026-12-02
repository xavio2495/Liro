import { normalizeTargets } from "./args.js";
import { type ChainState, readChainState } from "./chain.js";
import { assertSendAllowed, type Network, SignerError } from "./config.js";
import {
  assertStepAllowed,
  type BroadcastResult,
  broadcast,
  buildPlan,
  type TxPlan,
  type WindowOpts,
} from "./flow.js";
import { safeFetch } from "./http.js";
import type { KeyHandle } from "./keystore/handle.js";
import type { CallPlan, EvmWindow } from "./txs.js";

/**
 * Sizing and replacing an account's EVM window for a service that sends many contract calls under one window.
 *
 * Measured on diana (CHAIN-FACTS 6.1): `usedValue` is charged each call's CEILING (gasLimit x maxFee) and never
 * credited back; a window ends when `maxTxs` is used even with blocks left; opening a window REPLACES a live one and
 * throws its remainder away. So a service sizes `maxValue` as the SUM of the planned calls' `windowCostUqor`, and
 * reopens only when what is left cannot cover what comes next (`windowNeedsRotation`), never while budget remains.
 */

/** 7.0 hours at 1.46 s per block: the longest window one open covers (DESIGN-V2 §2.9). */
export const MAX_WINDOW_BLOCKS = 17_280;
export const MAX_WINDOW_TXS = 1_000;
/** a safety margin on top of the summed ceilings (a price that rises between planning and sending) */
export const DEFAULT_WINDOW_MARGIN_PCT = 10n;
/** fewer blocks than this left (about 15 minutes) counts as "about to expire" */
export const DEFAULT_MIN_BLOCKS_LEFT = 600n;

type PlanLike = Pick<CallPlan, "contract" | "windowCostUqor"> &
  Pick<Partial<CallPlan>, "windowNeedUqor">;

export interface WindowNeed {
  maxTxs: number;
  maxValueUqor: bigint;
  allowedTargets: string[];
}

/** What a set of planned calls needs from ONE window. Pure. */
export function windowNeed(
  plans: readonly PlanLike[],
  marginPct: bigint = DEFAULT_WINDOW_MARGIN_PCT,
): WindowNeed {
  if (plans.length === 0)
    throw new SignerError("INVALID_ARGUMENT", "no calls to size a window for");
  if (plans.length > MAX_WINDOW_TXS) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `a window admits at most ${MAX_WINDOW_TXS} transactions`,
    );
  }
  if (marginPct < 0n || marginPct > 100n) {
    throw new SignerError("INVALID_ARGUMENT", "the margin is a percentage from 0 to 100");
  }
  // a call that sends value needs the value in the window too (SPEC-PAYMENT F2: assumed, not measured)
  const sum = plans.reduce((a, p) => a + (p.windowNeedUqor ?? p.windowCostUqor), 0n);
  return {
    maxTxs: plans.length,
    maxValueUqor: (sum * (100n + marginPct) + 99n) / 100n,
    allowedTargets: normalizeTargets([...new Set(plans.map((p) => p.contract.toLowerCase()))]),
  };
}

export interface RotationVerdict {
  /** true: open a new window (which replaces any live one) */
  open: boolean;
  reason: string;
  /** what the current window still holds, and would be lost by reopening */
  lost?: { txs: string; valueUqor: string };
}

/**
 * Must a new window be opened before sending `next`? Pure. `found:false` (never opened, or deleted by a key rotation)
 * means open. A live window with enough transactions, value and blocks, scoped to every target, is left alone: reopening
 * would discard what remains.
 */
export function windowNeedsRotation(
  window: Pick<
    EvmWindow,
    | "found"
    | "live"
    | "nativeOnly"
    | "allowedTargets"
    | "remainingTxs"
    | "remainingValue"
    | "remainingBlocks"
  >,
  next: readonly PlanLike[],
  opts: { marginPct?: bigint; minBlocksLeft?: bigint } = {},
): RotationVerdict {
  if (!window.found)
    return { open: true, reason: "no window (never opened, or deleted by a key rotation)" };
  if (!window.live)
    return { open: true, reason: "the window is no longer live (expired or out of transactions)" };
  const need = windowNeed(next, opts.marginPct);
  const lost = { txs: window.remainingTxs.toString(), valueUqor: window.remainingValue.toString() };
  if (window.nativeOnly) return { open: true, reason: "the window is native-only", lost };
  if (window.remainingTxs < BigInt(need.maxTxs)) {
    return {
      open: true,
      reason: `${window.remainingTxs} transactions left, ${need.maxTxs} needed`,
      lost,
    };
  }
  if (window.remainingValue < need.maxValueUqor) {
    return {
      open: true,
      reason: `${window.remainingValue} uqor of window value left, ${need.maxValueUqor} needed`,
      lost,
    };
  }
  if (window.remainingBlocks < (opts.minBlocksLeft ?? DEFAULT_MIN_BLOCKS_LEFT)) {
    return { open: true, reason: `only ${window.remainingBlocks} blocks left`, lost };
  }
  const scoped = window.allowedTargets.length > 0;
  if (scoped) {
    const have = new Set(window.allowedTargets.map((t) => t.toLowerCase()));
    const missing = need.allowedTargets.filter((t) => !have.has(t.toLowerCase()));
    if (missing.length > 0) {
      return { open: true, reason: `the window is not scoped to ${missing.join(", ")}`, lost };
    }
  }
  return { open: false, reason: "the window covers the next calls" };
}

export interface WindowPlanRequest {
  net: Network;
  handle: KeyHandle;
  plans: readonly PlanLike[];
  /** window length in blocks, default and maximum 17,280 */
  blocks?: number;
  marginPct?: bigint;
}

export interface WindowPlan {
  need: WindowNeed;
  blocks: number;
  /** the open transaction, planned and simulated, never sent by planning */
  plan: TxPlan;
  /** what opening costs in uqor (a native transaction, about 21k) */
  openFeeUqor: bigint;
}

export interface WindowPlanDeps {
  readChainState?: (net: Network, address: string) => Promise<ChainState>;
  fetch?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
}

/** Plan the transaction that opens a window sized for `plans`. Sends nothing. */
export async function planWindowFor(
  req: WindowPlanRequest,
  deps: WindowPlanDeps = {},
): Promise<WindowPlan> {
  const need = windowNeed(req.plans, req.marginPct);
  const blocks = req.blocks ?? MAX_WINDOW_BLOCKS;
  if (!Number.isInteger(blocks) || blocks < 1 || blocks > MAX_WINDOW_BLOCKS) {
    throw new SignerError("INVALID_ARGUMENT", `blocks must be 1 to ${MAX_WINDOW_BLOCKS}`);
  }
  const id = req.handle.identity();
  const state = await (deps.readChainState ?? readChainState)(req.net, id.address);
  assertStepAllowed("open-window", state, id);
  const window: WindowOpts = {
    blocks,
    maxTxs: need.maxTxs,
    maxValueUqor: need.maxValueUqor,
    allowedTargets: need.allowedTargets,
  };
  const plan = await buildPlan(
    "open-window",
    id,
    req.net,
    state,
    deps.fetch ?? safeFetch,
    { window },
    deps.sleep,
  );
  return { need, blocks, plan, openFeeUqor: BigInt(plan.fee.amount[0]?.amount ?? "0") };
}

/** Broadcast the open. Same guards as every send: a pinned-deployment network, a handle allowed to send, a plan the node did not refuse. */
export async function broadcastWindow(
  req: Pick<WindowPlanRequest, "net" | "handle">,
  plan: TxPlan,
): Promise<BroadcastResult> {
  if (plan.step !== "open-window") {
    throw new SignerError("INVALID_ARGUMENT", "this plan is not a window open");
  }
  assertSendAllowed();
  if (!req.handle.canSendOn(req.net.profile ?? "diana")) {
    throw new SignerError(
      "SEND_NOT_ALLOWED",
      `this key handle is not allowed to send on ${req.net.profile ?? "diana"}`,
    );
  }
  return broadcast(plan, req.handle.identity(), req.net);
}
