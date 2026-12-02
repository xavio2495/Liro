import { liroRoomsAbi } from "@liro/abi";
import type { Abi, Hex } from "viem";
import { SignerError } from "../config.js";
import type { planEvmCall, sendEvmCall } from "../evm-call.js";
import type { broadcastWindow, planWindowFor } from "../window-plan.js";
import type { ChainContext, RouteCtx } from "./routes.js";

/**
 * One contract call that changes the chain, from a confirmed bridge operation: plan and simulate it (a call the contract
 * would refuse never reaches the prompt), say what happens to the EVM window, ask in the terminal, judge the chain again
 * after the yes, open the window if it is too small, send, and, when the node cannot be reached, retry a bounded number of
 * times after first checking whether an earlier attempt already landed (a resend of a call that was already mined would only
 * burn a fee). Any failure after the window was opened names the window transaction and its fee.
 */
export interface CallDeps {
  planCall: typeof planEvmCall;
  sendCall: typeof sendEvmCall;
  planWindow: typeof planWindowFor;
  openWindow: typeof broadcastWindow;
  /** waits between retries; tests pass an instant one */
  sleep?: (ms: number) => Promise<void>;
}

export const MAX_SEND_ATTEMPTS = 3;
const NOT_BROADCAST = new Set([
  "WOULD_REVERT",
  "TX_WOULD_FAIL",
  "WINDOW_NOT_READY",
  "SEND_NOT_ALLOWED",
  "CODEHASH_MISMATCH",
  "INVALID_ARGUMENT",
]);

export interface ConfirmedCall {
  ctx: RouteCtx;
  deps: CallDeps;
  /** the rooms chain context; not needed when `target` names another contract */
  chain?: ChainContext;
  data: Hex;
  selector: string;
  /** another contract than LiroRooms (the escrow): its address and the code hashes it may have; the ABI names the events */
  target?: {
    to: Hex;
    codeHashes: readonly string[];
    abi: Abi;
    maskRanges?: readonly (readonly [number, number])[];
  };
  /** native value in wei the call sends */
  value?: bigint;
  /** "anchor", "revocation": how the failure messages name the call */
  what: string;
  title: string;
  /** the terminal lines for this operation, given the plan and the window action */
  lines: (
    plan: { expectedFeeUqor: bigint; windowCostUqor: bigint },
    windowLine: string,
  ) => string[];
  /** facts that must still hold; run before the prompt is shown and again after the yes */
  recheck: () => Promise<void>;
  /** whether an earlier attempt already did the job (read from the chain), consulted before each retry */
  alreadyDone?: () => Promise<boolean>;
}

export async function confirmedCall(i: ConfirmedCall) {
  const { ctx, deps } = i;
  const rooms = (): { to: Hex; codeHashes: readonly string[] } => {
    if (!i.chain)
      throw new SignerError("NOT_CONFIGURED", "no contract is configured for this call");
    return {
      to: `0x${Buffer.from(i.chain.contract.address).toString("hex")}` as Hex,
      codeHashes: i.chain.contract.pinnedCodeHashes,
    };
  };
  const net = ctx.net();
  const handle = ctx.ks.handle;
  await i.recheck();
  const req = {
    net,
    handle,
    to: i.target?.to ?? rooms().to,
    data: i.data,
    codeHashes: i.target?.codeHashes ?? rooms().codeHashes,
    allowedSelectors: [i.selector],
    ...(i.value ? { value: i.value } : {}),
    ...(i.target?.maskRanges ? { maskRanges: i.target.maskRanges } : {}),
  };
  const refusal = (why: string) =>
    new SignerError(
      "WOULD_REVERT",
      `the contract would refuse this ${i.what}: ${why}. Nothing was sent.`,
    );
  let plan = await deps.planCall(req);
  if (plan.wouldRevert) throw refusal(plan.wouldRevert);
  const windowPlan = plan.window.ok
    ? undefined
    : await deps.planWindow({ net, handle, plans: [plan] });
  if (windowPlan && windowPlan.plan.simulation.status === "refused") {
    throw new SignerError(
      "TX_WOULD_FAIL",
      `the window cannot be opened: ${windowPlan.plan.simulation.message}`,
    );
  }
  const windowLine = windowPlan
    ? `window        ${plan.window.live ? "!! your live EVM window is too small and will be REPLACED (what is left in it is discarded)" : "your EVM window will be opened"}: ${windowPlan.need.maxTxs} transaction(s), up to ${windowPlan.need.maxValueUqor} uqor, ${windowPlan.blocks} blocks, costing about ${windowPlan.openFeeUqor} uqor`
    : "window        your EVM window is large enough";
  await ctx.confirm({ title: i.title, lines: i.lines(plan, windowLine) });

  // the person may have taken a while: the facts are judged again, now
  await i.recheck();
  let windowOpened: string | undefined;
  const afterWindow = (err: unknown): never => {
    if (windowOpened === undefined) throw err;
    const code = err instanceof SignerError ? err.code : "UNKNOWN";
    const message = err instanceof Error ? err.message : String(err);
    const fate =
      code === "TX_REVERTED"
        ? `the ${i.what} WAS sent: it was mined and reverted, and its fee is spent too.`
        : NOT_BROADCAST.has(code)
          ? `the ${i.what} was not sent.`
          : `whether the ${i.what} was sent is not known: check the chain before trying again.`;
    throw new SignerError(
      code,
      `${message} Your EVM window WAS opened first by transaction ${windowOpened} (fee about ${windowPlan?.openFeeUqor} uqor, already spent); ${fate}`,
    );
  };
  let sent: { txHash: string; block: string } | undefined;
  let attempts = 0;
  let recordedByEarlierAttempt = false;
  try {
    if (windowPlan) {
      const w = await deps.openWindow({ net, handle }, windowPlan.plan);
      windowOpened = w.txHash;
      plan = await deps.planCall(req); // the window changed what the call can do: plan it again
      if (plan.wouldRevert) throw refusal(plan.wouldRevert);
    }
    for (;;) {
      attempts += 1;
      try {
        sent = (await deps.sendCall(req, plan, i.target?.abi ?? liroRoomsAbi)) as {
          txHash: string;
          block: string;
        };
        break;
      } catch (err) {
        const transient = err instanceof SignerError && err.code === "NETWORK_UNAVAILABLE";
        if (!transient || attempts >= MAX_SEND_ATTEMPTS) throw err;
        await (deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))))(2_000 * attempts);
        if (i.alreadyDone && (await i.alreadyDone())) {
          recordedByEarlierAttempt = true; // the earlier attempt landed after all: nothing to resend
          break;
        }
        await i.recheck();
        plan = await deps.planCall(req);
        if (plan.wouldRevert) throw refusal(plan.wouldRevert);
      }
    }
  } catch (err) {
    return afterWindow(err);
  }
  return { sent, windowOpened, attempts, recordedByEarlierAttempt };
}
