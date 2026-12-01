import { fetchEvmWindow } from "@qorechain/sdk";
import type { Network } from "./config.js";
import { safeFetch } from "./http.js";

/** What the chain says about an account's EVM window: the SDK's own shape. */
export type EvmWindow = Awaited<ReturnType<typeof fetchEvmWindow>>;

/**
 * Read an account's EVM window (live, remaining transactions, remaining value and blocks, allowed targets).
 * Read-only, through the signer's one HTTP policy (timeout, redirect refusal). The one place the signer reads a window.
 */
export function readEvmWindow(
  net: Pick<Network, "rest">,
  address: string,
  f: typeof fetch = safeFetch,
): Promise<EvmWindow> {
  return fetchEvmWindow({ rest: net.rest, address, fetch: f });
}
