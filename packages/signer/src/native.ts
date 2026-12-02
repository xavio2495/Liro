import { type ChainState, readChainState } from "./chain.js";
import { assertSendAllowed, type Network, SignerError } from "./config.js";
import {
  assertStepAllowed,
  type BroadcastResult,
  broadcast,
  buildPlan,
  type ExtraOpts,
  type TxPlan,
} from "./flow.js";
import { safeFetch } from "./http.js";
import type { KeyHandle } from "./keystore/handle.js";

/**
 * A generic native (Cosmos-lane) transaction for a SERVICE (the gas sponsor's fee grants and revocations): the same
 * simulate-first, fail-closed, plausibility-bounded planning as the CLI's own steps, but the messages are the
 * caller's. Two safeguards because this is a "sign anything" door:
 *  - the caller must DECLARE which message type URLs it will ever sign (`allowedTypeUrls`), and any other message is
 *    refused before anything is signed (a bug or a hostile input cannot turn the sponsor into a signing oracle);
 *  - the signer is a KeyHandle (never a mnemonic) and must be allowed to send on this network.
 */
export interface NativeTxRequest {
  net: Network;
  handle: KeyHandle;
  messages: readonly { typeUrl: string; value: unknown }[];
  /** exact type URLs this service may sign; a message of any other type is refused */
  allowedTypeUrls: readonly string[];
  feeGranter?: string;
}

export interface NativeDeps {
  readChainState?: (net: Network, address: string) => Promise<ChainState>;
  fetch?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
}

export const MAX_NATIVE_MESSAGES = 16;

function check(req: NativeTxRequest): void {
  if (req.allowedTypeUrls.length === 0) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "allowedTypeUrls must name the message types this service may sign",
    );
  }
  if (req.messages.length === 0 || req.messages.length > MAX_NATIVE_MESSAGES) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `a native transaction carries 1 to ${MAX_NATIVE_MESSAGES} messages`,
    );
  }
  for (const m of req.messages) {
    if (typeof m.typeUrl !== "string" || !req.allowedTypeUrls.includes(m.typeUrl)) {
      throw new SignerError(
        "MESSAGE_TYPE_NOT_ALLOWED",
        `this service may not sign ${String(m.typeUrl)}: allowed are ${req.allowedTypeUrls.join(", ")}`,
      );
    }
  }
}

/** Plan (and simulate) a native transaction. Sends nothing. */
export async function planNativeTx(req: NativeTxRequest, deps: NativeDeps = {}): Promise<TxPlan> {
  check(req);
  const id = req.handle.identity();
  const state = await (deps.readChainState ?? readChainState)(req.net, id.address);
  assertStepAllowed("native", state, id);
  const extra: ExtraOpts = {
    messages: req.messages,
    ...(req.feeGranter ? { feeGranter: req.feeGranter } : {}),
  };
  return buildPlan("native", id, req.net, state, deps.fetch ?? safeFetch, extra, deps.sleep);
}

/**
 * Broadcast a planned native transaction. Refused unless: the plan was not refused by the node's simulation, the
 * network may be sent to at all (a profile with a pinned deployment), and the handle is allowed to send on it.
 */
export async function broadcastNative(
  req: NativeTxRequest,
  plan: TxPlan,
): Promise<BroadcastResult> {
  check(req);
  if (plan.step !== "native" || plan.messages.length !== req.messages.length) {
    throw new SignerError("INVALID_ARGUMENT", "this plan does not belong to this request");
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
