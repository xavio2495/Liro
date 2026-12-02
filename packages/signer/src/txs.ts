import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { qorToEvmAddress } from "@liro/envelope";
import {
  type Abi,
  BaseError,
  type Chain,
  ContractFunctionRevertedError,
  createWalletClient,
  ExecutionRevertedError,
  encodeFunctionData,
  type Hex,
  isAddress,
  parseEventLogs,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { assertQorAddress } from "./chain.js";
import { evmPublicClient } from "./clients.js";
import { type Network, SignerError } from "./config.js";
import { assertCodeHash, chainFor, DEFAULT_CONTRACT, hasCode, resolvePin } from "./evm.js";
import { READ_LIMITS, readJsonBounded } from "./files.js";
import {
  DEFAULT_FEE_MODE,
  evmCallGasLimit,
  type FeeMode,
  type FeeQuote,
  feeUqor,
  parseFeeMode,
  quoteFees,
  weiToUqorCeil,
} from "./gas.js";
import { safeFetch } from "./http.js";
import type { Identity } from "./keys.js";
import { evmTransport, NETWORK_POLICY } from "./policy.js";
import { redactShort } from "./redact.js";
import { type EvmWindow, readEvmWindow } from "./window.js";

const ARTIFACT = fileURLToPath(
  new URL("../../../contracts/out/LiroDataRoom.sol/LiroDataRoom.json", import.meta.url),
);
/** Shown in a dry run when the call would revert and no real estimate exists. */
const FALLBACK_GAS = 300_000n;

export type RoomFunction = "registerDocument" | "grant" | "revoke" | "recordAccess";

export interface RoomCall {
  functionName: RoomFunction;
  args: readonly unknown[];
  /** Human-readable arguments for the dry-run report. */
  summary: Record<string, unknown>;
}

export function loadAbi(path = ARTIFACT): Abi {
  try {
    const art = readJsonBounded(path, READ_LIMITS.artifact, "contract artifact") as { abi?: Abi };
    if (!art.abi) throw new Error("no abi");
    return art.abi;
  } catch {
    throw new SignerError(
      "NO_ARTIFACT",
      `cannot read the contract ABI at ${path}; run pnpm build:contracts`,
    );
  }
}

const hex32 = (name: string, v: string): Hex => {
  if (!/^0x[0-9a-f]{64}$/.test(v)) {
    throw new SignerError("INVALID_ARGUMENT", `${name} must be 0x + 64 lowercase hex characters`);
  }
  return v as Hex;
};

const uint64 = (name: string, v: string | number | bigint): bigint => {
  const s = String(v);
  if (!/^\d+$/.test(s) || BigInt(s) > 2n ** 64n - 1n) {
    throw new SignerError("INVALID_ARGUMENT", `${name} must be an unsigned 64-bit integer`);
  }
  return BigInt(s);
};

/** The fields `seal` prints, or the same fields given as flags. */
export interface RegisterDocFields {
  docId: string;
  manifestHash: string;
  bodyHash: string;
  memberSetDigest: string;
  epoch: string | number;
  uri: string;
}

export function registerDocCall(f: RegisterDocFields): RoomCall {
  if (!f.uri)
    throw new SignerError(
      "INVALID_ARGUMENT",
      "uri is required (the contract refuses an empty one)",
    );
  const args = [
    hex32("docId", f.docId),
    hex32("manifestHash", f.manifestHash),
    hex32("bodyHash", f.bodyHash),
    f.uri,
    hex32("memberSetDigest", f.memberSetDigest),
    uint64("epoch", f.epoch),
  ] as const;
  return {
    functionName: "registerDocument",
    args,
    summary: {
      docId: args[0],
      manifestHash: args[1],
      bodyHash: args[2],
      uri: args[3],
      memberSetDigest: args[4],
      epoch: args[5].toString(),
    },
  };
}

/** `--to` is qor1 addresses; the contract takes 0x. The mapping is a pure re-encoding. */
function toEvmList(list: readonly string[]): Hex[] {
  if (list.length === 0)
    throw new SignerError("INVALID_ARGUMENT", "--to needs at least one qor1 address");
  if (new Set(list).size !== list.length)
    throw new SignerError("INVALID_ARGUMENT", "--to has a duplicate");
  return list.map((a) => qorToEvmAddress(assertQorAddress(a)).toLowerCase() as Hex);
}

export function grantCall(docId: string, to: readonly string[], expiry: string): RoomCall {
  const evm = toEvmList(to);
  const exp = uint64("--expiry", expiry);
  return {
    functionName: "grant",
    args: [hex32("docId", docId), evm, exp],
    summary: {
      docId,
      recipients: to.map((q, i) => ({ qor1: q, evm: evm[i] })),
      expiry: exp.toString(),
    },
  };
}

export function revokeCall(docId: string, to: string): RoomCall {
  const [evm] = toEvmList([to]);
  return {
    functionName: "revoke",
    args: [hex32("docId", docId), evm],
    summary: { docId, recipient: { qor1: to, evm } },
  };
}

export function recordAccessCall(docId: string): RoomCall {
  return { functionName: "recordAccess", args: [hex32("docId", docId)], summary: { docId } };
}

export function roomAddress(env: NodeJS.ProcessEnv = process.env): Hex {
  const a = env.LIRO_DATAROOM_ADDRESS?.trim();
  if (!a) throw new SignerError("NO_CONTRACT", "LIRO_DATAROOM_ADDRESS is not set (see .env)");
  if (!isAddress(a, { strict: true })) {
    throw new SignerError("INVALID_ARGUMENT", "LIRO_DATAROOM_ADDRESS is not a valid 0x address");
  }
  return a as Hex;
}

/** Read-only commands fall back to the deployed, code-hash-pinned contract; writes never guess. */
export function readRoomAddress(env: NodeJS.ProcessEnv = process.env): string {
  return env.LIRO_DATAROOM_ADDRESS?.trim() || DEFAULT_CONTRACT;
}

export interface CallPlan {
  contract: Hex;
  caller: string;
  /** a RoomFunction name, or the 4-byte selector of a raw-calldata call */
  functionName: string;
  summary: RoomCall["summary"];
  data: Hex;
  gasLimit: bigint;
  gasSource: "estimated" | "fallback";
  /** How the tx will be priced and what it can cost (see gas.ts). */
  fees: FeeQuote;
  /** wei per gas ceiling the tx is sent with (legacy gasPrice, or eip1559 maxFeePerGas). */
  gasPriceWei: bigint;
  /** uqor expected at today's quote: the gas the node estimated x the expected price. */
  expectedFeeUqor: bigint;
  /** uqor at the ceiling: gasLimit x the max price. The window must hold at least this. */
  windowCostUqor: bigint;
  /** Native value (wei) the call carries; absent or 0 for a call that sends none. */
  valueWei?: bigint;
  /** What the window must hold for this call: the fee ceiling plus the value, when the window counts the value (assumed). */
  windowNeedUqor?: bigint;
  /** Set when the node says the call would revert right now (wrong caller, no grant, bad epoch...). */
  wouldRevert?: string;
  window: {
    ok: boolean;
    problems: string[];
    live: boolean;
    remainingBlocks: string;
    remainingTxs: string;
    remainingValue: string;
    allowedTargets: string[];
  };
}

/**
 * What a failed EVM RPC call means. ONLY a decoded contract revert (or a bare "execution reverted") says
 * anything about the call; every other failure (HTTP 5xx, 429, timeout, bad JSON, DNS) says nothing and must
 * never be reported as "the contract would refuse this".
 */
export type EvmFailure = { kind: "revert"; reason: string } | { kind: "network"; message: string };

export function classifyEvmError(err: unknown): EvmFailure {
  if (err instanceof BaseError) {
    const r = err.walk((e) => e instanceof ContractFunctionRevertedError);
    if (r instanceof ContractFunctionRevertedError) {
      return { kind: "revert", reason: r.data?.errorName ?? r.reason ?? r.shortMessage };
    }
    if (err.walk((e) => e instanceof ExecutionRevertedError)) {
      return { kind: "revert", reason: "execution reverted" };
    }
    return { kind: "network", message: redactShort(err.shortMessage, 200) };
  }
  return { kind: "network", message: redactShort(String(err), 200) };
}

/** The planner's view of the node. The real one speaks viem and REST; tests hand in fakes. */
export type { EvmWindow };
export interface PlanRpc {
  hasCode(address: Hex): Promise<boolean>;
  /** Throws a viem error if the call would revert or the RPC fails: see classifyEvmError. */
  simulate(args: {
    address: Hex;
    abi: Abi;
    functionName: string;
    args: readonly unknown[];
    account: Hex;
  }): Promise<void>;
  estimateGas(args: { account: Hex; to: Hex; data: Hex; value?: bigint }): Promise<bigint>;
  gasPrice(): Promise<bigint>;
  /** eth_maxPriorityFeePerGas: only read for --fee-mode eip1559. */
  maxPriorityFeePerGas(): Promise<bigint>;
  window(address: string): Promise<EvmWindow>;
  /** raw-calldata simulation for callers that hold calldata, not an ABI call (a service) */
  simulateRaw?(a: { account: Hex; to: Hex; data: Hex; value?: bigint }): Promise<void>;
}

export function viemPlanRpc(net: Network): PlanRpc {
  const pub = evmPublicClient(net, chainFor(net));
  return {
    hasCode: (address) => hasCode(net, address),
    simulate: async (a) => {
      await pub.simulateContract({
        address: a.address,
        abi: a.abi,
        functionName: a.functionName,
        args: a.args,
        account: a.account,
      });
    },
    simulateRaw: async (a) => {
      await pub.call({
        account: a.account,
        to: a.to,
        data: a.data,
        ...(a.value ? { value: a.value } : {}),
      });
    },
    estimateGas: (a) => pub.estimateGas(a),
    gasPrice: () => pub.getGasPrice(),
    maxPriorityFeePerGas: () => pub.estimateMaxPriorityFeePerGas(),
    window: (address) => readEvmWindow(net, address),
  };
}

function clientFor(net: Network, chain: Chain) {
  return evmPublicClient(net, chainFor(net));
}

/** Run one RPC step of the planner; any failure that is not a SignerError becomes NETWORK_UNAVAILABLE. */
async function rpcStep<T>(label: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof SignerError) throw err;
    const f = classifyEvmError(err);
    throw new SignerError(
      "NETWORK_UNAVAILABLE",
      `${label} failed: ${f.kind === "network" ? f.message : f.reason}. Nothing was sent.`,
    );
  }
}

/** Everything needed to decide, with nothing sent: revert check, gas from the node, window fit. */
export async function planCall(
  net: Network,
  id: Identity,
  contract: Hex,
  call: RoomCall,
  abi: Abi = loadAbi(),
  rpc: PlanRpc = viemPlanRpc(net),
  feeMode: FeeMode = DEFAULT_FEE_MODE,
): Promise<CallPlan> {
  if (!(await rpcStep("checking the contract code", () => rpc.hasCode(contract)))) {
    throw new SignerError("NO_CONTRACT", `no contract code at ${contract}`);
  }
  const account = id.evmAddress as Hex;
  const data = encodeFunctionData({ abi, functionName: call.functionName, args: call.args });
  return planCallData(
    id,
    contract,
    data,
    call.functionName,
    call.summary,
    () =>
      rpc.simulate({
        address: contract,
        abi,
        functionName: call.functionName,
        args: call.args,
        account,
      }),
    rpc,
    feeMode,
  );
}

/**
 * The shared core of every contract-write plan: simulate (a decoded revert is a statement about the contract, an RPC
 * failure is not), estimate gas, price it, and check the window. `simulate` is a closure so the same logic serves an
 * ABI call (the CLI) and raw calldata (a service).
 */
export async function planCallData(
  id: Identity,
  contract: Hex,
  data: Hex,
  functionName: string,
  summary: RoomCall["summary"],
  simulate: () => Promise<unknown>,
  rpc: PlanRpc,
  feeMode: FeeMode = DEFAULT_FEE_MODE,
  valueWei = 0n,
): Promise<CallPlan> {
  const account = id.evmAddress as Hex;
  // "Would revert" is a statement about the CONTRACT, so only a decoded revert may say it. An RPC that failed
  // (503, timeout, bad JSON) is NETWORK_UNAVAILABLE: the operator must not go hunting for a contract problem.
  let wouldRevert: string | undefined;
  try {
    await simulate();
  } catch (err) {
    const f = classifyEvmError(err);
    if (f.kind === "network") {
      throw new SignerError(
        "NETWORK_UNAVAILABLE",
        `simulating the call failed: ${f.message}. Nothing was sent.`,
      );
    }
    wouldRevert = f.reason;
  }
  let gasLimit = FALLBACK_GAS;
  let estimated: bigint | undefined;
  let gasSource: CallPlan["gasSource"] = "fallback";
  if (!wouldRevert) {
    try {
      const est = await rpc.estimateGas({
        account,
        to: contract,
        data,
        ...(valueWei > 0n ? { value: valueWei } : {}),
      });
      estimated = est;
      gasLimit = evmCallGasLimit(est);
      gasSource = "estimated";
    } catch (err) {
      const f = classifyEvmError(err);
      if (f.kind === "network") {
        throw new SignerError(
          "NETWORK_UNAVAILABLE",
          `estimating gas failed: ${f.message}. Nothing was sent.`,
        );
      }
      wouldRevert = f.reason;
    }
  }
  const nodePrice = await rpcStep("reading the gas price", () => rpc.gasPrice());
  const nodeTip =
    feeMode === "eip1559"
      ? await rpcStep("reading the priority fee", () => rpc.maxPriorityFeePerGas())
      : 0n;
  const fees = quoteFees(feeMode, nodePrice, nodeTip);
  const gasPriceWei = fees.maxPriceWei;
  const windowCostUqor = feeUqor(gasLimit, fees.maxPriceWei);
  const expectedFeeUqor = feeUqor(estimated ?? gasLimit, fees.expectedPriceWei);

  const w = await rpcStep("reading the EVM window", () => rpc.window(id.address));
  const problems: string[] = [];
  if (!w.found || !w.live) problems.push("no live window");
  if (w.nativeOnly) problems.push("window is native-only");
  if (
    w.allowedTargets.length > 0 &&
    !w.allowedTargets.some((t) => t.toLowerCase() === contract.toLowerCase())
  ) {
    problems.push("window is scoped to other contracts");
  }
  if (w.remainingTxs < 1n) problems.push("window has no txs left");
  // A value the call sends is assumed to count against the window's cap too (SPEC-PAYMENT F2: not measured yet), so the
  // window must hold the fee ceiling plus the value. Assuming it does can only make the check stricter.
  const windowNeedUqor = windowCostUqor + (valueWei > 0n ? weiToUqorCeil(valueWei) : 0n);
  if (w.remainingValue < windowNeedUqor) {
    problems.push(
      `window has ${w.remainingValue} uqor left, this call needs up to ${windowNeedUqor}`,
    );
  }
  return {
    contract,
    caller: id.evmAddress,
    functionName,
    summary,
    data,
    gasLimit,
    gasSource,
    fees,
    gasPriceWei,
    expectedFeeUqor,
    windowCostUqor,
    ...(valueWei > 0n ? { valueWei, windowNeedUqor } : {}),
    ...(wouldRevert ? { wouldRevert } : {}),
    window: {
      ok: problems.length === 0,
      problems,
      live: w.live,
      remainingBlocks: w.remainingBlocks.toString(),
      remainingTxs: w.remainingTxs.toString(),
      remainingValue: w.remainingValue.toString(),
      allowedTargets: w.allowedTargets,
    },
  };
}

/** Printable form of a plan (bigints as strings). */
export function describePlan(p: CallPlan) {
  return {
    contract: p.contract,
    caller: p.caller,
    function: p.functionName,
    arguments: p.summary,
    gasLimit: p.gasLimit.toString(),
    gasSource: p.gasSource,
    feeMode: p.fees.mode,
    gasPriceWei: p.gasPriceWei.toString(),
    ...(p.fees.maxPriorityFeeWei !== undefined
      ? { maxPriorityFeeWei: p.fees.maxPriorityFeeWei.toString() }
      : {}),
    expectedFeeUqor: p.expectedFeeUqor.toString(),
    windowCostUqor: p.windowCostUqor.toString(),
    ...(p.valueWei ? { valueWei: p.valueWei.toString() } : {}),
    ...(p.wouldRevert ? { wouldRevert: p.wouldRevert } : {}),
    window: p.window,
  };
}

export async function sendCall(net: Network, id: Identity, plan: CallPlan, abi: Abi = loadAbi()) {
  if (plan.wouldRevert) {
    throw new SignerError(
      "WOULD_REVERT",
      `the contract would refuse this call: ${plan.wouldRevert}. Nothing sent.`,
    );
  }
  if (!plan.window.ok) throw new SignerError("WINDOW_NOT_READY", plan.window.problems.join("; "));
  const chain = chainFor(net);
  const account = privateKeyToAccount(id.account.privateKey as Hex);
  if (account.address.toLowerCase() !== id.evmAddress.toLowerCase()) {
    throw new SignerError(
      "EVM_KEY_MISMATCH",
      "derived EVM key does not match the account's 0x address",
    );
  }
  // The send is never retried by the transport: a resend of the same raw tx would be answered "already known".
  const wallet = createWalletClient({
    account,
    chain,
    transport: evmTransport(net.evmRpc, { retry: false }),
  });
  const pub = clientFor(net, chain);
  const hash = await wallet.sendTransaction({
    account,
    chain,
    to: plan.contract,
    data: plan.data,
    ...(plan.valueWei ? { value: plan.valueWei } : {}),
    gas: plan.gasLimit,
    ...(plan.fees.mode === "eip1559"
      ? {
          type: "eip1559" as const,
          maxFeePerGas: plan.fees.maxPriceWei,
          maxPriorityFeePerGas: plan.fees.maxPriorityFeeWei ?? 0n,
        }
      : { type: "legacy" as const, gasPrice: plan.fees.maxPriceWei }),
  });
  const receipt = await pub.waitForTransactionReceipt({
    hash,
    timeout: NETWORK_POLICY.inclusionTimeoutMs,
    pollingInterval: NETWORK_POLICY.inclusionPollMs,
  });
  const events = parseEventLogs({ abi, logs: receipt.logs }).map((l) => l.eventName);
  if (receipt.status !== "success") {
    throw new SignerError(
      "TX_REVERTED",
      `tx ${hash} reverted on chain (gas used ${receipt.gasUsed})`,
    );
  }
  return {
    txHash: hash,
    block: receipt.blockNumber.toString(),
    gasUsed: receipt.gasUsed.toString(),
    events,
  };
}

/** Where a write goes and what its code must hash to. */
export interface WriteTarget {
  contract: Hex;
  /** Lowercase keccak256 of the runtime code this call insists on. */
  pin: string;
  /** How the tx is priced: `legacy` (default, proven on diana) or `eip1559` (opt-in). */
  feeMode: FeeMode;
}

/**
 * The contract a write command targets: `--contract`, else LIRO_DATAROOM_ADDRESS (writes never guess a
 * default), plus the code-hash pin it must match (built-in for the shipped contract, `--expect-codehash`
 * for any other). Pure: every usage error here is raised before any network call.
 */
export function resolveWriteTarget(
  opts: { contract?: string; expectCodeHash?: string; feeMode?: string } = {},
  env: NodeJS.ProcessEnv = process.env,
): WriteTarget {
  const contract = opts.contract ?? roomAddress(env);
  if (!isAddress(contract, { strict: true })) {
    throw new SignerError("INVALID_ARGUMENT", "--contract is not a valid 0x address");
  }
  return {
    contract: contract as Hex,
    pin: resolvePin(contract, opts.expectCodeHash).pinned,
    feeMode: parseFeeMode(opts.feeMode),
  };
}

export interface WriteDeps {
  assertCodeHash: typeof assertCodeHash;
  planCall: typeof planCall;
  sendCall: typeof sendCall;
}

const REAL_WRITE_DEPS: WriteDeps = { assertCodeHash, planCall, sendCall };

/**
 * One path for every LiroDataRoom write: the contract's code must hash to the pin BEFORE anything is
 * planned or signed (the reads already enforce the same rule), then plan (revert check, gas, window fit),
 * and send only when `live`.
 */
export async function runWrite(
  net: Network,
  id: Identity,
  target: WriteTarget,
  call: RoomCall,
  live: boolean,
  deps: WriteDeps = REAL_WRITE_DEPS,
) {
  const pinned = await deps.assertCodeHash(net, target.contract, target.pin);
  const plan = await deps.planCall(
    net,
    id,
    target.contract,
    call,
    undefined,
    undefined,
    target.feeMode,
  );
  const report = { pinnedCodeHash: pinned.codeHash, ...describePlan(plan) };
  if (!live) return { dryRun: true, broadcast: false, ...report };
  return { ...report, ...(await deps.sendCall(net, id, plan)) };
}
