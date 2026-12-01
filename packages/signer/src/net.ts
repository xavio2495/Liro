import { LIRO } from "@liro/envelope";
import type { FetchLike } from "./chain.js";
import { type Network, SignerError } from "./config.js";
import { fetchJson, safeFetch } from "./http.js";

function requireHttps(label: string, url: string) {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new SignerError("INSECURE_ENDPOINT", `${label} is not a valid URL`);
  }
  if (u.protocol !== "https:") {
    throw new SignerError("INSECURE_ENDPOINT", `${label} must be https, got ${u.protocol}`);
  }
}

async function getJson(f: FetchLike, url: string, init?: RequestInit): Promise<unknown> {
  const { status, json } = await fetchJson(f, url, init);
  if (status < 200 || status >= 300 || json === undefined) {
    throw new SignerError(
      "NETWORK_UNAVAILABLE",
      `${url} could not be read: HTTP ${status}${json === undefined ? " (no JSON body)" : ""}`,
    );
  }
  return json;
}

/**
 * Before anything is read for a decision or signed: every endpoint is https and the node behind it
 * says it is the chain of the selected profile (REST and RPC) and its EVM chain id (diana: qorechain-diana, 9800). A mistyped or hostile QORE_REST /
 * QORE_RPC can then never point a signed tx at another chain.
 */
export async function assertNetworkEndpoints(
  net: Network,
  f: FetchLike = safeFetch,
): Promise<void> {
  const expectedChain = net.chainId;
  const expectedEvm = net.evmChainId ?? LIRO.evmChainId;
  const expectedEvmHex = `0x${expectedEvm.toString(16)}`;
  requireHttps("QORE_REST", net.rest);
  requireHttps("QORE_RPC", net.rpc);
  requireHttps("QORE_EVM_RPC", net.evmRpc);
  const [rest, rpc, evm] = await Promise.all([
    getJson(f, `${net.rest}/cosmos/base/tendermint/v1beta1/node_info`),
    getJson(f, `${net.rpc}/status`),
    getJson(f, net.evmRpc, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
    }),
  ]);
  const restNet = (rest as { default_node_info?: { network?: string } }).default_node_info?.network;
  const rpcNet = (rpc as { result?: { node_info?: { network?: string } } }).result?.node_info
    ?.network;
  const evmId = (evm as { result?: string }).result;
  if (restNet !== expectedChain) {
    throw new SignerError(
      "NETWORK_REFUSED",
      `REST reports network "${restNet}", not ${expectedChain}`,
    );
  }
  if (rpcNet !== expectedChain) {
    throw new SignerError(
      "NETWORK_REFUSED",
      `RPC reports network "${rpcNet}", not ${expectedChain}`,
    );
  }
  if (typeof evmId !== "string" || evmId.toLowerCase() !== expectedEvmHex) {
    throw new SignerError(
      "NETWORK_REFUSED",
      `EVM RPC reports chain id ${String(evmId)}, not ${expectedEvm}`,
    );
  }
}

/** The old name, kept for the callers and tests written before profiles: it now checks whichever network `net` is. */
export const assertDianaEndpoints = assertNetworkEndpoints;
