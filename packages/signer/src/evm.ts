import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { fetchEvmWindow } from "@qorechain/sdk";
import {
  type Chain,
  createPublicClient,
  createWalletClient,
  defineChain,
  type Hex,
  isAddress,
  keccak256,
  parseAbi,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { type Network, SignerError } from "./config.js";
import { safeFetch } from "./http.js";
import type { Identity } from "./keys.js";
import { evmTransport, NETWORK_POLICY } from "./policy.js";

const ARTIFACT = fileURLToPath(
  new URL("../../../contracts/out/LiroDataRoom.sol/LiroDataRoom.json", import.meta.url),
);

export function chainFor(net: Network): Chain {
  return defineChain({
    id: 9800,
    name: "QoreChain diana",
    nativeCurrency: { name: "QOR", symbol: "QOR", decimals: 18 },
    rpcUrls: { default: { http: [net.evmRpc] } },
  });
}

export function readBytecode(path = ARTIFACT): { bytecode: Hex; sha256: string } {
  let art: { bytecode?: { object?: string } };
  try {
    art = JSON.parse(readFileSync(path, "utf8"));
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
  /** wei, the fee cap we will send (and the window is sized against). */
  gasPriceWei: bigint;
  /** uqor the window must hold for this one tx: gasLimit x fee cap, rounded up. */
  windowCostUqor: bigint;
}

const WEI_PER_UQOR = 1_000_000_000_000n;

/** Size the deploy from the node's own estimate, with headroom, never a guess. */
export async function planDeploy(net: Network, id: Identity, bytecode: Hex): Promise<DeployPlan> {
  const pub = createPublicClient({
    chain: chainFor(net),
    transport: evmTransport(net.evmRpc),
  });
  const [estimate, gasPrice] = await Promise.all([
    pub.estimateGas({ account: id.evmAddress as Hex, data: bytecode }),
    pub.getGasPrice(),
  ]);
  const gasLimit = (estimate * 125n) / 100n;
  const gasPriceWei = (gasPrice * 150n) / 100n;
  const windowCostUqor = (gasLimit * gasPriceWei + WEI_PER_UQOR - 1n) / WEI_PER_UQOR;
  return { gasLimit, gasPriceWei, windowCostUqor };
}

/** Contract creation needs a live window with no target list and not native-only. */
export async function assertDeployWindow(net: Network, id: Identity, plan: DeployPlan) {
  const w = await fetchEvmWindow({ rest: net.rest, address: id.address, fetch: safeFetch });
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

export async function deployContract(net: Network, id: Identity, bytecode: Hex, plan: DeployPlan) {
  const chain = chainFor(net);
  const account = privateKeyToAccount(id.account.privateKey as Hex);
  if (account.address.toLowerCase() !== id.evmAddress.toLowerCase()) {
    throw new SignerError(
      "KEY_MISMATCH",
      "derived EVM key does not match the account's 0x address",
    );
  }
  // The send is never retried by the transport: a resend of the same raw tx would be answered "already known".
  const wallet = createWalletClient({
    account,
    chain,
    transport: evmTransport(net.evmRpc, { retry: false }),
  });
  const pub = createPublicClient({
    chain,
    transport: evmTransport(net.evmRpc),
  });
  const hash = await wallet.sendTransaction({
    account,
    chain,
    type: "legacy",
    data: bytecode,
    gas: plan.gasLimit,
    gasPrice: plan.gasPriceWei,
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
  const code = await pub.getCode({ address: receipt.contractAddress });
  const owner = await pub.readContract({
    address: receipt.contractAddress,
    abi: parseAbi(["function owner() view returns (address)"]),
    functionName: "owner",
  });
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
  const pub = createPublicClient({
    chain: chainFor(net),
    transport: evmTransport(net.evmRpc),
  });
  const code = await pub.getCode({ address: address as Hex });
  return code !== undefined && code !== "0x";
}

/** The deployed LiroDataRoom on diana (deploy tx 0xbcdefa32…, block 11102467). */
export const DEFAULT_CONTRACT = "0x201182cf11d32f379ad340202b4130b1cd12dea0";
/** keccak256 of that contract's runtime code (owner is an immutable, so this pins THIS deployment). */
export const DEFAULT_CODE_HASH =
  "0x6deea3c07a31766623ca578b9a0a10a614b5ecdecf37e337e126dfa7d9e8619c";

/** keccak256 of the runtime code at `address`; throws if there is no code. */
export async function contractCodeHash(net: Network, address: string): Promise<string> {
  if (!isAddress(address, { strict: true })) {
    throw new SignerError("INVALID_ARGUMENT", "contract is not a valid 0x address");
  }
  const pub = createPublicClient({
    chain: chainFor(net),
    transport: evmTransport(net.evmRpc),
  });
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
