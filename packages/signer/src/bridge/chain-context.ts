import { RUNTIME_CODE_HASHES } from "@liro/abi";
import { ViemChainReader, ViemKeyStatusReader } from "@liro/chain-reader";
import { LIRO, type v2 } from "@liro/envelope";
import { bech32ToHex, fetchPqcStatus } from "@qorechain/sdk";
import { type Hex, isAddress, keccak256 } from "viem";
import { toBytes } from "../chain.js";
import { evmPublicClient } from "../clients.js";
import { type Network, SignerError } from "../config.js";
import { chainFor } from "../evm.js";
import { safeFetch } from "../http.js";
import { v2Addresses } from "../v2-addresses.js";
import { chainReaderV2 } from "./chain-v2.js";
import type { ChainContext } from "./routes.js";

/**
 * The bridge's chain context (SPEC-BRIDGE §6.5), from the environment: LIRO_ROOMS_ADDRESS names the deployed LiroRooms
 * (and LIRO_KEY_STATUS_ADDRESS the LiroKeyStatus, optional). The rooms contract's identity is verified on use: the chain
 * id, the runtime code hash against the pin in the ABI package, the version. With no address the bridge says "not
 * configured" instead of guessing a contract.
 */
const bareHex = (h: string): string => h.replace(/^0x/, "").toLowerCase();
const hexBytes = (h: string): Uint8Array => Uint8Array.from(Buffer.from(bareHex(h), "hex"));

export function chainContextFrom(
  net: Network,
  env: NodeJS.ProcessEnv = process.env,
): (() => Promise<ChainContext>) | undefined {
  const addrs = v2Addresses(net, env);
  const rooms = addrs.rooms;
  if (!rooms) return undefined;
  if (!isAddress(rooms, { strict: true })) {
    throw new SignerError("INVALID_ARGUMENT", "LIRO_ROOMS_ADDRESS is not a valid 0x address");
  }
  const status = addrs.keyStatus;
  if (status && !isAddress(status, { strict: true })) {
    throw new SignerError("INVALID_ARGUMENT", "LIRO_KEY_STATUS_ADDRESS is not a valid 0x address");
  }
  const pinned = [RUNTIME_CODE_HASHES.LiroRooms.toLowerCase()];
  const evmChainId = net.evmChainId ?? LIRO.evmChainId;

  return async () => {
    const reader = new ViemChainReader({
      rpcUrls: [net.evmRpc],
      address: rooms as Hex,
      expectedChainId: evmChainId,
      codeHashes: pinned,
    });
    await reader.verifyIdentity(); // the code at the address must be the pinned LiroRooms
    let keyStatus: ViemKeyStatusReader | undefined;
    if (status) {
      keyStatus = new ViemKeyStatusReader({
        rpcUrls: [net.evmRpc],
        address: status as Hex,
        expectedChainId: evmChainId,
      });
      await keyStatus.verifyIdentity();
    }
    const code = await evmPublicClient(net, chainFor(net)).getCode({ address: rooms as Hex });
    const keys: v2.SignerKeysV2 = {
      resolve: async (ref) => {
        if (ref.kind === 3) return ref.publicKey;
        if (ref.kind === 2) return null; // a device's key comes from its card in the document's trailer, judged by the verifier
        const st = await fetchPqcStatus({ rest: net.rest, address: ref.account, fetch: safeFetch });
        return (st.registered ? toBytes(st.pubkey) : undefined) ?? null;
      },
      account20: (address) => hexBytes(bech32ToHex(address)),
    };
    const hexOf = (b: Uint8Array) => Buffer.from(b).toString("hex");
    return {
      revokedAt: (room, doc, leaves) =>
        reader.isRevoked(hexOf(room), hexOf(doc), leaves.map(hexOf)),
      reader: chainReaderV2({ rooms: reader, ...(keyStatus ? { keyStatus } : {}), net }),
      keys,
      contract: {
        address: hexBytes(rooms),
        codeHash: code && code !== "0x" ? keccak256(code) : null,
        pinnedCodeHashes: pinned,
      },
      expected: {
        chainId: LIRO.chainId,
        evmChainId,
        appId: LIRO.appId,
        purpose: LIRO.purpose,
      },
    };
  };
}
