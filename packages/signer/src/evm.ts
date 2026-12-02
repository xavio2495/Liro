import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { DEFAULT_DEPLOYMENT, LIRO } from "@liro/envelope";
import {
  type Abi,
  type Chain,
  createWalletClient,
  defineChain,
  type Hex,
  hexToBytes,
  isAddress,
  keccak256,
  parseAbi,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { evmPublicClient } from "./clients.js";
import { type Network, SignerError } from "./config.js";
import { READ_LIMITS, readJsonBounded } from "./files.js";
import {
  DEFAULT_FEE_MODE,
  evmDeployGasLimit,
  type FeeMode,
  type FeeQuote,
  feeUqor,
  quoteFees,
} from "./gas.js";
import { safeFetch } from "./http.js";
import type { Identity } from "./keys.js";
import { evmTransport, NETWORK_POLICY } from "./policy.js";
import { readEvmWindow } from "./window.js";

const ARTIFACT = fileURLToPath(
  new URL("../../../contracts/out/LiroDataRoom.sol/LiroDataRoom.json", import.meta.url),
);

export function chainFor(net: Network): Chain {
  return defineChain({
    id: net.evmChainId ?? LIRO.evmChainId,
    name: "QoreChain diana",
    nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 },
    rpcUrls: { default: { http: [net.evmRpc] } },
  });
}

export function readBytecode(path = ARTIFACT): { bytecode: Hex; sha256: string } {
  let art: { bytecode?: { object?: string } };
  try {
    art = readJsonBounded(path, READ_LIMITS.artifact, "contract artifact") as typeof art;
  } catch {
    throw new SignerError("NO_ARTIFACT", `cannot read ${path}; run pnpm build:contracts first`);
  }
  const obj = art.bytecode?.object;
  if (!obj || !/^0x[0-9a-fA-F]+$/.test(obj)) {
    throw new SignerError("NO_ARTIFACT", `${path} has no creation bytecode`);
  }
  return { bytecode: obj as Hex, sha256: createHash("sha256").update(obj).digest("hex") };
}

export interface DeployPlan {
  gasLimit: bigint;
  /** How the deploy is priced and what it can cost (see gas.ts). */
  fees: FeeQuote;
  /** wei per gas ceiling the tx is sent with (legacy gasPrice, or eip1559 maxFeePerGas); the window is sized against it. */
  gasPriceWei: bigint;
  /** uqor expected at today's quote: the node's estimate x the expected price. */
  expectedFeeUqor: bigint;
  /** uqor the window must hold for this one tx: gasLimit x the max price, rounded up. */
  windowCostUqor: bigint;
}

/** The deploy planner's view of the node (tests hand in fakes). */
export interface DeployRpc {
  estimateGas(args: { account: Hex; data: Hex }): Promise<bigint>;
  gasPrice(): Promise<bigint>;
  maxPriorityFeePerGas(): Promise<bigint>;
}

function viemDeployRpc(net: Network): DeployRpc {
  const pub = evmPublicClient(net, chainFor(net));
  return {
    estimateGas: (a) => pub.estimateGas(a),
    gasPrice: () => pub.getGasPrice(),
    maxPriorityFeePerGas: () => pub.estimateMaxPriorityFeePerGas(),
  };
}

/** Size the deploy from the node's own estimate, with the headroom set in gas.ts, never a guess. */
export async function planDeploy(
  net: Network,
  id: Identity,
  bytecode: Hex,
  feeMode: FeeMode = DEFAULT_FEE_MODE,
  rpc: DeployRpc = viemDeployRpc(net),
): Promise<DeployPlan> {
  const [estimate, gasPrice, tip] = await Promise.all([
    rpc.estimateGas({ account: id.evmAddress as Hex, data: bytecode }),
    rpc.gasPrice(),
    feeMode === "eip1559" ? rpc.maxPriorityFeePerGas() : Promise.resolve(0n),
  ]);
  const gasLimit = evmDeployGasLimit(estimate);
  const fees = quoteFees(feeMode, gasPrice, tip);
  return {
    gasLimit,
    fees,
    gasPriceWei: fees.maxPriceWei,
    expectedFeeUqor: feeUqor(estimate, fees.expectedPriceWei),
    windowCostUqor: feeUqor(gasLimit, fees.maxPriceWei),
  };
}

/** Contract creation needs a live window with no target list and not native-only. */
export async function assertDeployWindow(net: Network, id: Identity, plan: DeployPlan) {
  const w = await readEvmWindow(net, id.address);
  const problems: string[] = [];
  if (!w.found || !w.live) problems.push("no live window");
  if (w.allowedTargets.length > 0)
    problems.push("window is scoped (allowed_targets set); deploy needs an unscoped one");
  if (w.nativeOnly) problems.push("window is native-only");
  if (w.remainingTxs < 1n) problems.push("window has no txs left");
  if (w.remainingValue < plan.windowCostUqor) {
    problems.push(`window has ${w.remainingValue} uqor left, deploy needs ${plan.windowCostUqor}`);
  }
  return {
    ok: problems.length === 0,
    problems,
    window: {
      live: w.live,
      remainingBlocks: w.remainingBlocks.toString(),
      remainingTxs: w.remainingTxs.toString(),
      remainingValue: w.remainingValue.toString(),
      allowedTargets: w.allowedTargets,
      nativeOnly: w.nativeOnly,
    },
  };
}

/**
 * Send a contract-creation transaction and wait for it: returns the hash and the receipt, and refuses a creation that
 * did not create a contract. What the new contract must then say about itself is the caller's check (V1: `owner()`;
 * V2: the code hash and the descriptor's read-backs).
 */
export interface SentDeploy {
  hash: Hex;
  receipt: {
    contractAddress: Hex;
    gasUsed: bigint;
    blockNumber: bigint;
    effectiveGasPrice: bigint;
  };
  getCode(address: Hex): Promise<Hex | undefined>;
  /** a read-only call against a deployed contract */
  read(address: Hex, abi: Abi, functionName: string, args: readonly unknown[]): Promise<unknown>;
}

export async function sendDeploy(
  net: Network,
  id: Identity,
  bytecode: Hex,
  plan: DeployPlan,
): Promise<SentDeploy> {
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
  const pub = evmPublicClient(net, chain);
  const hash = await wallet.sendTransaction({
    account,
    chain,
    data: bytecode,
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
  if (receipt.status !== "success" || !receipt.contractAddress) {
    throw new SignerError(
      "DEPLOY_FAILED",
      `deploy tx ${hash} did not create a contract (${receipt.status})`,
    );
  }
  return {
    hash,
    receipt: {
      contractAddress: receipt.contractAddress,
      gasUsed: receipt.gasUsed,
      blockNumber: receipt.blockNumber,
      effectiveGasPrice: receipt.effectiveGasPrice,
    },
    getCode: (address) => pub.getCode({ address }),
    read: (address, abi, functionName, args) =>
      pub.readContract({ address, abi, functionName, args } as never),
  };
}

export async function deployContract(net: Network, id: Identity, bytecode: Hex, plan: DeployPlan) {
  const sent = await sendDeploy(net, id, bytecode, plan);
  const { hash, receipt } = sent;
  const code = await sent.getCode(receipt.contractAddress);
  const owner = (await sent.read(
    receipt.contractAddress,
    parseAbi(["function owner() view returns (address)"]),
    "owner",
    [],
  )) as string;
  if (!code || code === "0x" || owner.toLowerCase() !== id.evmAddress.toLowerCase()) {
    throw new SignerError(
      "DEPLOY_UNVERIFIED",
      `contract at ${receipt.contractAddress} failed the owner check`,
    );
  }
  return {
    txHash: hash,
    contractAddress: receipt.contractAddress,
    owner,
    gasUsed: receipt.gasUsed.toString(),
    block: receipt.blockNumber.toString(),
    effectiveGasPriceWei: receipt.effectiveGasPrice.toString(),
  };
}

/**
 * True when `address` already holds code on the node. A configured address that already has the
 * contract means a second deploy would only burn gas, so deploy refuses it unless forced.
 */
export async function hasCode(net: Network, address: string): Promise<boolean> {
  if (!isAddress(address, { strict: true })) {
    throw new SignerError("INVALID_ARGUMENT", "LIRO_DATAROOM_ADDRESS is not a valid 0x address");
  }
  const pub = evmPublicClient(net, chainFor(net));
  const code = await pub.getCode({ address: address as Hex });
  return code !== undefined && code !== "0x";
}

/** The deployed LiroDataRoom on diana (deploy tx 0xbcdefa32…, block 11102467). */
export const DEFAULT_CONTRACT: string = DEFAULT_DEPLOYMENT.contract;
/** keccak256 of that contract's runtime code (owner is an immutable, so this pins THIS deployment). */
export const DEFAULT_CODE_HASH: string = DEFAULT_DEPLOYMENT.codeHash;

/** keccak256 of runtime code with the given [start, length] byte ranges zeroed (a contract whose constructor sets immutables). */
export function maskedKeccak(code: Hex, ranges: readonly (readonly [number, number])[]): string {
  const bytes = hexToBytes(code);
  for (const [start, length] of ranges) bytes.fill(0, start, start + length);
  return keccak256(bytes);
}

/** `contractCodeHash` for a contract with immutables: the ranges the compiler reported are zeroed first. */
export async function maskedContractCodeHash(
  net: Network,
  address: string,
  ranges: readonly (readonly [number, number])[],
): Promise<string> {
  if (!isAddress(address, { strict: true })) {
    throw new SignerError("INVALID_ARGUMENT", "contract is not a valid 0x address");
  }
  const pub = evmPublicClient(net, chainFor(net));
  const code = await pub.getCode({ address: address as Hex });
  if (!code || code === "0x") {
    throw new SignerError("NO_CONTRACT", `no contract code at ${address}`);
  }
  return maskedKeccak(code, ranges);
}

/** keccak256 of the runtime code at `address`; throws if there is no code. */
export async function contractCodeHash(net: Network, address: string): Promise<string> {
  if (!isAddress(address, { strict: true })) {
    throw new SignerError("INVALID_ARGUMENT", "contract is not a valid 0x address");
  }
  const pub = evmPublicClient(net, chainFor(net));
  const code = await pub.getCode({ address: address as Hex });
  if (!code || code === "0x") {
    throw new SignerError("NO_CONTRACT", `no contract code at ${address}`);
  }
  return keccak256(code);
}

/**
 * The code-hash pin to check `contract` against, or a usage error. Pure: it touches no network, so a
 * mistyped or unpinned contract is refused before anything is read or signed.
 * The default contract has a built-in pin; any other needs `--expect-codehash`.
 */
export function resolvePin(
  contract: string,
  expectCodeHash?: string,
): { pinned: string; isDefault: boolean } {
  const isDefault = contract.toLowerCase() === DEFAULT_CONTRACT;
  const pinned = (expectCodeHash ?? (isDefault ? DEFAULT_CODE_HASH : undefined))?.toLowerCase();
  if (!pinned) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `${contract} is not the default contract; pass --expect-codehash <keccak256 of its runtime code>`,
    );
  }
  if (!/^0x[0-9a-f]{64}$/.test(pinned)) {
    throw new SignerError("INVALID_ARGUMENT", "--expect-codehash must be 0x + 64 hex characters");
  }
  return { pinned, isDefault };
}

/**
 * The trust root of `open`: the contract it reads uploader, anchor and epoch from. Its runtime code
 * must hash to what the reader expects, or a look-alike contract could hand back any record.
 * The default contract has a built-in pin; any other address needs --expect-codehash.
 */
export async function assertCodeHash(
  net: Network,
  address: string,
  expect: string | undefined,
): Promise<{ contract: string; codeHash: string }> {
  const lower = address.toLowerCase();
  const wanted = (
    expect ?? (lower === DEFAULT_CONTRACT ? DEFAULT_CODE_HASH : undefined)
  )?.toLowerCase();
  if (!wanted) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `${address} is not the default contract; pass --expect-codehash <keccak256 of its runtime code>`,
    );
  }
  if (!/^0x[0-9a-f]{64}$/.test(wanted)) {
    throw new SignerError("INVALID_ARGUMENT", "--expect-codehash must be 0x + 64 hex characters");
  }
  const actual = await contractCodeHash(net, address);
  if (actual !== wanted) {
    throw new SignerError(
      "CODEHASH_MISMATCH",
      `the code at ${address} hashes to ${actual}, not the expected ${wanted}. Refusing to trust its records.`,
    );
  }
  return { contract: lower, codeHash: actual };
}
