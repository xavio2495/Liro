import type { Abi, Hex } from "viem";
import { isAddress } from "viem";
import { assertSendAllowed, type Network, SignerError } from "./config.js";
import { contractCodeHash, maskedContractCodeHash } from "./evm.js";
import type { FeeMode } from "./gas.js";
import type { KeyHandle } from "./keystore/handle.js";
import { type CallPlan, type PlanRpc, planCallData, sendCall, viemPlanRpc } from "./txs.js";

/**
 * A contract call for a SERVICE (the gas sponsor's `anchor`, `anchorBatch`, `anchorReceipts`): raw calldata sent from a
 * KeyHandle's EVM account under its window, with the same simulate-first, gas-estimate, fee-quote and window-check
 * rules as the CLI's contract writes (they share one core, `planCallData`). Because it takes arbitrary calldata the
 * caller must pin what it may touch:
 *  - `to` must run code whose keccak256 is in `codeHashes` (a SET: each release is a new hash, SPEC-CONTRACT §4);
 *  - the 4-byte selector must be in `allowedSelectors`;
 *  - calldata is bounded (the public gateways reject a request body over 128 KiB: about 60 KB of binary data).
 * Nothing is sent by planning, and a plan the node says would revert is never sent.
 */
export interface EvmCallRequest {
  net: Network;
  handle: KeyHandle;
  to: Hex;
  data: Hex;
  /** keccak256 hashes of the runtime code `to` may have */
  codeHashes: readonly string[];
  /** 0x + 8 hex: the function selectors this service may send */
  allowedSelectors: readonly string[];
  feeMode?: FeeMode;
  /** native value in wei the call sends (only a payment does); absent = none */
  value?: bigint;
  /** [start, length] byte ranges of `to`'s runtime code that hold immutables: zeroed before the code is hashed */
  maskRanges?: readonly (readonly [number, number])[];
}

export interface EvmCallDeps {
  rpc?: PlanRpc;
  codeHash?: (net: Network, address: string) => Promise<string>;
}

/** 60,000 bytes: half of the gateways' 128 KiB body limit after hex doubling (CHAIN-FACTS 2.4). */
export const MAX_EVM_CALLDATA_BYTES = 60_000;

const HEX32 = /^0x[0-9a-f]{64}$/;
const SELECTOR = /^0x[0-9a-f]{8}$/;

function check(req: EvmCallRequest): string {
  if (!isAddress(req.to, { strict: false })) {
    throw new SignerError("INVALID_ARGUMENT", "the call target is not a valid 0x address");
  }
  if (req.codeHashes.length === 0 || req.codeHashes.some((h) => !HEX32.test(h.toLowerCase()))) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "codeHashes must be a non-empty set of keccak256 hashes (0x + 64 hex)",
    );
  }
  if (
    req.allowedSelectors.length === 0 ||
    req.allowedSelectors.some((s) => !SELECTOR.test(s.toLowerCase()))
  ) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "allowedSelectors must be a non-empty list of 4-byte selectors (0x + 8 hex)",
    );
  }
  if (!/^0x([0-9a-fA-F]{2})*$/.test(req.data) || req.data.length < 10) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "calldata must be 0x + whole bytes, at least a 4-byte selector",
    );
  }
  if ((req.data.length - 2) / 2 > MAX_EVM_CALLDATA_BYTES) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `calldata is over ${MAX_EVM_CALLDATA_BYTES} bytes: split the batch`,
    );
  }
  if (req.value !== undefined && (req.value < 0n || req.value >= 2n ** 128n)) {
    throw new SignerError("INVALID_ARGUMENT", "the value to send is out of range");
  }
  const selector = req.data.slice(0, 10).toLowerCase();
  if (!req.allowedSelectors.some((s) => s.toLowerCase() === selector)) {
    throw new SignerError(
      "CALL_NOT_ALLOWED",
      `this service may not call ${selector}: allowed are ${req.allowedSelectors.join(", ")}`,
    );
  }
  return selector;
}

/** Plan (and simulate) a contract call. Sends nothing. */
export async function planEvmCall(req: EvmCallRequest, deps: EvmCallDeps = {}): Promise<CallPlan> {
  const selector = check(req);
  const id = req.handle.identity();
  // trust root first: the code at `to` must be exactly a pinned release, before anything else is asked of it
  const ranges = req.maskRanges;
  const hashOf =
    deps.codeHash ??
    (ranges ? (n: Network, a: string) => maskedContractCodeHash(n, a, ranges) : contractCodeHash);
  const actual = (await hashOf(req.net, req.to)).toLowerCase();
  if (!req.codeHashes.some((h) => h.toLowerCase() === actual)) {
    throw new SignerError(
      "CODEHASH_MISMATCH",
      `the code at ${req.to} hashes to ${actual}, which is not one of the ${req.codeHashes.length} pinned release(s). Refusing to call it.`,
    );
  }
  const rpc = deps.rpc ?? viemPlanRpc(req.net);
  if (!rpc.simulateRaw) {
    throw new SignerError("INVALID_ARGUMENT", "this RPC adapter cannot simulate raw calldata");
  }
  const simulateRaw = rpc.simulateRaw.bind(rpc);
  return planCallData(
    id,
    req.to,
    req.data,
    selector,
    {} as Parameters<typeof planCallData>[4],
    () =>
      simulateRaw({
        account: id.evmAddress as Hex,
        to: req.to,
        data: req.data,
        ...(req.value ? { value: req.value } : {}),
      }),
    rpc,
    req.feeMode,
    req.value ?? 0n,
  );
}

/** Send a planned contract call. Refused for a plan that would revert, a window that is not ready, or a mismatched plan. */
export async function sendEvmCall(req: EvmCallRequest, plan: CallPlan, abi: Abi = []) {
  check(req);
  if (
    plan.contract.toLowerCase() !== req.to.toLowerCase() ||
    plan.data.toLowerCase() !== req.data.toLowerCase() ||
    (plan.valueWei ?? 0n) !== (req.value ?? 0n)
  ) {
    throw new SignerError("INVALID_ARGUMENT", "this plan does not belong to this request");
  }
  assertSendAllowed();
  if (!req.handle.canSendOn(req.net.profile ?? "diana")) {
    throw new SignerError(
      "SEND_NOT_ALLOWED",
      `this key handle is not allowed to send on ${req.net.profile ?? "diana"}`,
    );
  }
  return sendCall(req.net, req.handle.identity(), plan, abi);
}
