// The ChainReader over the real V2 contract, through viem and the generated ABI (@liro/abi). Read-only: `eth_call`,
// `eth_getCode`, `eth_chainId` and the block number, nothing else.
//
// What this reader does NOT take on trust:
//  - which network and which contract it talks to: `verifyIdentity()` checks the chain id, `version() == 2.x` and the
//    deployed code hash against a pinned SET (V2 has no proxies, so once at start and on any endpoint change is enough);
//  - a single endpoint's word: with two or more endpoints, every read that gates access (document, revocation, anchored
//    hash) is made at the SAME block on all of them and must agree, or it fails. This is the interim until the light client.
import { liroKeyStatusAbi, liroRoomsAbi, RUNTIME_CODE_HASHES } from "@liro/abi";
import {
  type Abi,
  type Address,
  createPublicClient,
  getAbiItem,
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

/** Every endpoint is on the expected chain, has code at the address that is one of the pinned hashes, and reports version 2.x. */
async function verifyContract(
  clients: PublicClient[],
  address: Address,
  abi: Abi,
  expectedChainId: number | undefined,
  codeHashes: Set<string>,
): Promise<void> {
  for (const [i, c] of clients.entries()) {
    if (expectedChainId !== undefined) {
      const id = await c.getChainId();
      if (id !== expectedChainId) {
        throw new ChainIdentityError(
          `endpoint ${i + 1} is on chain ${id}, expected ${expectedChainId}`,
        );
      }
    }
    const code = await c.getCode({ address });
    if (!code || code === "0x")
      throw new ChainIdentityError(`no contract at ${address} on endpoint ${i + 1}`);
    if (codeHashes.size > 0 && !codeHashes.has(bare(keccak256(code)))) {
      throw new ChainIdentityError(
        `the code at ${address} is not one of the pinned deployments (endpoint ${i + 1})`,
      );
    }
    const v = (await c.readContract({
      address,
      abi,
      functionName: "version" as never,
    })) as readonly [number, number];
    if (v[0] !== 2)
      throw new ChainIdentityError(`the contract reports version ${v[0]}.${v[1]}, expected 2.x`);
  }
}

/** One view call on every endpoint at the same block; the answers must be identical. Shared by the readers below. */
async function readAcross(
  clients: PublicClient[],
  address: Address,
  abi: Abi,
  functionName: string,
  args: readonly unknown[],
  atBlock?: bigint,
): Promise<unknown> {
  const call = (c: PublicClient, blockNumber?: bigint) =>
    c.readContract({
      address,
      abi,
      functionName: functionName as never,
      args: args as never,
      ...(blockNumber !== undefined ? { blockNumber } : {}),
    });
  if (atBlock !== undefined) {
    // a read pinned to one block: every endpoint answers for that block and the answers must agree
    const answers = await Promise.all(clients.map((c) => call(c, atBlock)));
    return agree(answers, functionName, atBlock);
  }
  if (clients.length === 1) return call(clients[0] as PublicClient);
  const heights = await Promise.all(clients.map((c) => c.getBlockNumber()));
  const at = heights.reduce((a, b) => (a < b ? a : b));
  const answers = await Promise.all(clients.map((c) => call(c, at)));
  return agree(answers, functionName, at);
}

function agree(answers: unknown[], functionName: string, at: bigint): unknown {
  const show = (v: unknown) => JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? `${x}n` : x));
  const first = show(answers[0]);
  for (const a of answers.slice(1)) {
    if (show(a) !== first) {
      throw new ChainIdentityError(`endpoints disagree about ${functionName} at block ${at}`);
    }
  }
  return answers[0];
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
  verifyIdentity(): Promise<void> {
    return verifyContract(
      this.clients,
      this.address,
      liroRoomsAbi,
      this.expectedChainId,
      this.codeHashes,
    );
  }

  /** One read. With several endpoints: the same block on all, and the answers must be identical. */
  private read(functionName: string, args: readonly unknown[]): Promise<unknown> {
    return readAcross(this.clients, this.address, liroRoomsAbi, functionName, args);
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

  /**
   * Looks for a `ReceiptsAnchored` event of a room that matches a batch exactly (root, count and window), in the blocks from
   * `fromBlock` to the lowest head the endpoints have reached. Every endpoint must return the same matching events or the
   * read fails: a node that claims a batch was anchored when it was not would lose that batch's receipts for good.
   */
  async findReceiptsAnchored(
    roomId: string,
    fromBlock: bigint,
    want: { root: string; count: number; fromTs: bigint; toTs: bigint },
  ): Promise<{ txHash: string; block: number } | null> {
    const heads = await Promise.all(this.clients.map((c) => c.getBlockNumber()));
    const to = heads.reduce((a, b) => (a < b ? a : b));
    const event = getAbiItem({ abi: liroRoomsAbi, name: "ReceiptsAnchored" }) as never;
    const answers: string[] = [];
    let first: { txHash: string; block: number } | null = null;
    for (const [i, c] of this.clients.entries()) {
      let found: { txHash: string; block: number } | null = null;
      for (let a = fromBlock < 0n ? 0n : fromBlock; a <= to; a += 10_000n) {
        const b = a + 9_999n < to ? a + 9_999n : to;
        const logs = (await c.getLogs({
          address: this.address,
          event,
          args: { roomId: hex32(roomId) },
          fromBlock: a,
          toBlock: b,
        } as never)) as unknown as {
          args: { root: Hex; count: number; fromTs: bigint; toTs: bigint };
          transactionHash: Hex;
          blockNumber: bigint;
        }[];
        const hit = logs.find(
          (l) =>
            bare(l.args.root) === bare(want.root) &&
            Number(l.args.count) === want.count &&
            l.args.fromTs === want.fromTs &&
            l.args.toTs === want.toTs,
        );
        if (hit) {
          found = { txHash: hit.transactionHash, block: Number(hit.blockNumber) };
          break;
        }
      }
      answers.push(found ? `${found.txHash}:${found.block}` : "none");
      if (i === 0) first = found;
    }
    if (new Set(answers).size > 1)
      throw new ChainIdentityError("endpoints disagree about a ReceiptsAnchored event");
    return first;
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

  /** The room, or null when it does not exist (the contract answers a zero admin for an unknown room). */
  async getRoom(roomId: string): Promise<RoomRecord | null> {
    const [admin, delay, flags, migratedTo, migratedRoomId] = (await this.read("getRoom", [
      hex32(roomId),
    ])) as readonly [Address, bigint, number, Address, Hex];
    if (/^0x0{40}$/.test(admin)) return null;
    return {
      admin: admin.toLowerCase(),
      delay,
      flags,
      migratedTo: /^0x0{40}$/.test(migratedTo) ? null : migratedTo.toLowerCase(),
      migratedRoomId: /^0x0{64}$/.test(migratedRoomId) ? null : bare(migratedRoomId),
    };
  }

  /** The full anchor of one epoch, or null when that epoch is not anchored. */
  async anchorAt(
    roomId: string,
    docId: string,
    epoch: number | bigint,
  ): Promise<AnchorRecord | null> {
    const [manifestHash, anchoredAt, anchoredBlock, status] = (await this.read("anchorAt", [
      hex32(roomId),
      hex32(docId),
      BigInt(epoch),
    ])) as readonly [Hex, bigint, bigint, number];
    if (status === 0) return null;
    return { manifestHash: bare(manifestHash), anchoredAt, anchoredBlock, status };
  }

  /** What an account's roles looked like over time in a room (`mask` 0 and zero times for an account that never held one). */
  async roleIntervalOf(roomId: string, account: string): Promise<RoleInterval> {
    const [mask, grantedAt, revokedAt, compromisedSince, regranted] = (await this.read(
      "roleIntervalOf",
      [hex32(roomId), account as Address],
    )) as readonly [number, bigint, bigint, bigint, boolean];
    return { mask, grantedAt, revokedAt, compromisedSince, regranted };
  }

  /** The room's event log head and sequence number, at a block when given (the indexer's check against what it folded). */
  async logHeadOf(roomId: string, blockNumber?: bigint): Promise<{ head: string; seq: bigint }> {
    const r = (await readAcross(
      this.clients,
      this.address,
      liroRoomsAbi,
      "logHeadOf",
      [hex32(roomId)],
      blockNumber,
    )) as readonly [Hex, bigint];
    return { head: bare(r[0]), seq: r[1] };
  }

  async latestBlock(): Promise<bigint> {
    return this.clients[0]?.getBlockNumber() as Promise<bigint>;
  }
}

export interface RoomRecord {
  admin: string;
  delay: bigint;
  flags: number;
  /** The contract the room moved to (0x…), or null. */
  migratedTo: string | null;
  migratedRoomId: string | null;
}
export interface AnchorRecord {
  manifestHash: string;
  anchoredAt: bigint;
  anchoredBlock: bigint;
  status: number;
}
export interface RoleInterval {
  mask: number;
  grantedAt: bigint;
  revokedAt: bigint;
  compromisedSince: bigint;
  regranted: boolean;
}

export interface KeyStatusOptions {
  rpcUrls?: string[];
  /** The LiroKeyStatus contract. */
  address: Address;
  transports?: Transport[];
  /** The EVM chain id this deployment must be on. */
  expectedChainId?: number;
  /** Accepted runtime-code hashes; defaults to the release this package was built against. */
  codeHashes?: string[];
}

/** Reads the key-status contract (the card watermark an account has raised). Read-only; same multi-endpoint rule. */
export class ViemKeyStatusReader {
  private readonly clients: PublicClient[];
  private readonly address: Address;
  private readonly expectedChainId: number | undefined;
  private readonly codeHashes: Set<string>;

  constructor(o: KeyStatusOptions) {
    this.address = o.address;
    this.expectedChainId = o.expectedChainId;
    this.codeHashes = new Set((o.codeHashes ?? [RUNTIME_CODE_HASHES.LiroKeyStatus]).map(bare));
    const transports =
      o.transports ?? (o.rpcUrls ?? []).map((u) => http(u, { timeout: 8_000, retryCount: 1 }));
    if (transports.length === 0) throw new ChainIdentityError("no endpoint configured");
    this.clients = transports.map((t) => createPublicClient({ transport: t }));
  }

  /** Throws unless every endpoint is on the expected chain and the contract is the pinned LiroKeyStatus, version 2.x. */
  verifyIdentity(): Promise<void> {
    return verifyContract(
      this.clients,
      this.address,
      liroKeyStatusAbi,
      this.expectedChainId,
      this.codeHashes,
    );
  }

  /** Several accounts at once (the contract allows 256 per call), in the order given. */
  async cardsNotBeforeMany(accounts: string[], blockNumber?: bigint): Promise<bigint[]> {
    return [
      ...((await readAcross(
        this.clients,
        this.address,
        liroKeyStatusAbi,
        "cardsNotBeforeMany",
        [accounts as Address[]],
        blockNumber,
      )) as readonly bigint[]),
    ];
  }

  /** Cards signed before this time (Unix seconds) by the account are not accepted; 0 when it never raised it. */
  async cardsNotBefore(account: string, blockNumber?: bigint): Promise<bigint> {
    return (await readAcross(
      this.clients,
      this.address,
      liroKeyStatusAbi,
      "cardsNotBefore",
      [account as Address],
      blockNumber,
    )) as bigint;
  }
}
