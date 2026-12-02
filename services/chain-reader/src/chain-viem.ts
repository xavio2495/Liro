// The ChainReader over the real V2 contract, through viem and the generated ABI (@liro/abi). Read-only: `eth_call`,
// `eth_getCode`, `eth_chainId` and the block number, nothing else.
//
// What this reader does NOT take on trust:
//  - which network and which contract it talks to: `verifyIdentity()` checks the chain id, `version() == 2.x` and the
//    deployed code hash against a pinned SET (V2 has no proxies, so once at start and on any endpoint change is enough);
//  - a single endpoint's word: with two or more endpoints, every read that gates access (document, revocation, anchored
//    hash) is made at the SAME block on all of them and must agree, or it fails. This is the interim until the light client.
import { liroRoomsAbi } from "@liro/abi";
import {
  type Address,
  createPublicClient,
  type Hex,
  http,
  keccak256,
  type PublicClient,
  type Transport,
} from "viem";
import type { ChainReader, DocumentRecord } from "./chain.js";
import { UNKNOWN_DOCUMENT } from "./chain.js";

const hex32 = (s: string): Hex => `0x${s}` as Hex;
const bare = (h: string): string => h.toLowerCase().replace(/^0x/, "");

export class ChainIdentityError extends Error {
  constructor(message: string) {
    super(`chain: ${message}`);
    this.name = "ChainIdentityError";
  }
}

export interface ViemChainOptions {
  /** JSON-RPC endpoints; two or more turn on cross-checking. */
  rpcUrls?: string[];
  address: Address;
  /** Test hook: ready transports, one per endpoint (for example viem's `custom`). */
  transports?: Transport[];
  /** The EVM chain id this deployment must be on. */
  expectedChainId?: number;
  /** keccak256 of the runtime code of the accepted deployments (a set: a migration adds a hash, never replaces the pin). */
  codeHashes?: string[];
}

export class ViemChainReader implements ChainReader {
  private readonly clients: PublicClient[];
  private readonly address: Address;
  private readonly expectedChainId: number | undefined;
  private readonly codeHashes: Set<string>;

  constructor(o: ViemChainOptions) {
    this.address = o.address;
    this.expectedChainId = o.expectedChainId;
    this.codeHashes = new Set((o.codeHashes ?? []).map(bare));
    const transports =
      o.transports ?? (o.rpcUrls ?? []).map((u) => http(u, { timeout: 8_000, retryCount: 1 }));
    if (transports.length === 0) throw new ChainIdentityError("no endpoint configured");
    this.clients = transports.map((t) => createPublicClient({ transport: t }));
  }

  /** Throws unless every endpoint is on the expected chain and the contract at the address is the pinned V2 code. */
  async verifyIdentity(): Promise<void> {
    for (const [i, c] of this.clients.entries()) {
      if (this.expectedChainId !== undefined) {
        const id = await c.getChainId();
        if (id !== this.expectedChainId) {
          throw new ChainIdentityError(
            `endpoint ${i + 1} is on chain ${id}, expected ${this.expectedChainId}`,
          );
        }
      }
      const code = await c.getCode({ address: this.address });
      if (!code || code === "0x")
        throw new ChainIdentityError(`no contract at ${this.address} on endpoint ${i + 1}`);
      if (this.codeHashes.size > 0 && !this.codeHashes.has(bare(keccak256(code)))) {
        throw new ChainIdentityError(
          `the code at ${this.address} is not one of the pinned deployments (endpoint ${i + 1})`,
        );
      }
      const v = (await c.readContract({
        address: this.address,
        abi: liroRoomsAbi,
        functionName: "version",
      })) as readonly [number, number];
      if (v[0] !== 2)
        throw new ChainIdentityError(`the contract reports version ${v[0]}.${v[1]}, expected 2.x`);
    }
  }

  /** One read. With several endpoints: the same block on all, and the answers must be identical. */
  private async read(functionName: string, args: readonly unknown[]): Promise<unknown> {
    const call = (c: PublicClient, blockNumber?: bigint) =>
      c.readContract({
        address: this.address,
        abi: liroRoomsAbi,
        functionName: functionName as never,
        args: args as never,
        ...(blockNumber !== undefined ? { blockNumber } : {}),
      });
    if (this.clients.length === 1) return call(this.clients[0] as PublicClient);
    const heights = await Promise.all(this.clients.map((c) => c.getBlockNumber()));
    const at = heights.reduce((a, b) => (a < b ? a : b));
    const answers = await Promise.all(this.clients.map((c) => call(c, at)));
    const first = JSON.stringify(answers[0], (_k, v) => (typeof v === "bigint" ? `${v}n` : v));
    for (const a of answers.slice(1)) {
      if (JSON.stringify(a, (_k, v) => (typeof v === "bigint" ? `${v}n` : v)) !== first) {
        throw new ChainIdentityError(`endpoints disagree about ${functionName} at block ${at}`);
      }
    }
    return answers[0];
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
    return this.clients[0]?.getBlockNumber() as Promise<bigint>;
  }
}
