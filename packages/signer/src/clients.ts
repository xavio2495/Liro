import { type Chain, createPublicClient, type PublicClient, type Transport } from "viem";
import type { Network } from "./config.js";
import { evmTransport } from "./policy.js";

/**
 * THE way the signer builds a read-only EVM client: every contract read goes through here.
 *
 * `ccipRead: false` is deliberate. EIP-3668 lets a contract (or a node answering for one) reply to an `eth_call`
 * with an `OffchainLookup` revert that tells the client to fetch a URL of the replier's choosing and feed the
 * answer back. viem follows that by default, so a hostile gateway could make this CLI send requests to arbitrary
 * hosts, from the user's machine, and have the answer treated as chain data. Liro's contract never needs it: an
 * OffchainLookup is refused as an error, nothing is fetched.
 */
export function evmPublicClient(net: Network, chain: Chain): PublicClient<Transport, Chain> {
  return createPublicClient({
    chain,
    transport: evmTransport(net.evmRpc),
    ccipRead: false,
  });
}
