// The ChainReader over the real V2 contract, through viem and the generated ABI (@liro/abi). Read-only: `eth_call` and
// the block number, nothing else. Endpoints are tried in order (a quorum read comes with the light client).
import { liroRoomsAbi } from "@liro/abi";
import {
  type Address,
  createPublicClient,
  fallback,
  type Hex,
  http,
  type PublicClient,
  type Transport,
} from "viem";
import type { ChainReader, DocumentRecord } from "./chain.js";
import { UNKNOWN_DOCUMENT } from "./chain.js";

const hex32 = (s: string): Hex => `0x${s}` as Hex;
const bare = (h: string): string => h.toLowerCase().replace(/^0x/, "");

export interface ViemChainOptions {
  /** JSON-RPC endpoints, tried in order. */
  rpcUrls?: string[];
  address: Address;
  /** Test hook: a ready transport (for example viem's `custom`). */
  transport?: Transport;
}

export class ViemChainReader implements ChainReader {
  private readonly client: PublicClient;
  private readonly address: Address;

  constructor(o: ViemChainOptions) {
    this.address = o.address;
    const transport =
      o.transport ??
      fallback((o.rpcUrls ?? []).map((u) => http(u, { timeout: 8_000, retryCount: 1 })));
    this.client = createPublicClient({ transport });
  }

  private read<F extends string>(functionName: F, args: readonly unknown[]): Promise<unknown> {
    return this.client.readContract({
      address: this.address,
      abi: liroRoomsAbi,
      functionName: functionName as never,
      args: args as never,
    });
  }

  async getDocument(roomId: string, docId: string): Promise<DocumentRecord> {
    const r = (await this.read("getDocument", [hex32(roomId), hex32(docId)])) as readonly [
      Hex,
      bigint,
      number,
      number,
      bigint,
      bigint,
      bigint,
      bigint,
    ];
    const [
      manifestHash,
      epoch,
      formatVersion,
      status,
      anchoredAt,
      anchoredBlock,
      registeredAt,
      registeredBlock,
    ] = r;
    if (status === 0) return UNKNOWN_DOCUMENT; // the contract answers zeros for an unknown document
    return {
      manifestHash: bare(manifestHash),
      epoch,
      formatVersion,
      status,
      anchoredAt,
      anchoredBlock,
      registeredAt,
      registeredBlock,
    };
  }

  async getAnchoredHash(roomId: string, docId: string, epoch: number): Promise<string | null> {
    const r = (await this.read("anchorAt", [
      hex32(roomId),
      hex32(docId),
      BigInt(epoch),
    ])) as readonly [Hex, bigint, bigint, number];
    return r[3] === 0 ? null : bare(r[0]);
  }

  async isRevoked(roomId: string, docId: string, leaves: string[]): Promise<bigint[]> {
    const out = (await this.read("isRevoked", [
      hex32(roomId),
      hex32(docId),
      leaves.map(hex32),
    ])) as readonly bigint[];
    return [...out];
  }

  async roleOf(roomId: string, account: string): Promise<number> {
    return Number(await this.read("roleOf", [hex32(roomId), account as Address]));
  }

  async getRoomFlags(roomId: string): Promise<number> {
    const r = (await this.read("getRoom", [hex32(roomId)])) as readonly [
      Address,
      bigint,
      number,
      Address,
      Hex,
    ];
    return r[2];
  }

  async latestBlock(): Promise<bigint> {
    return this.client.getBlockNumber();
  }
}
