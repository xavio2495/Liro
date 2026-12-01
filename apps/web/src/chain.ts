import {
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  hexToBytes,
  http,
  type PublicClient,
} from "viem";
import { ROOM_ABI } from "./abi.js";
import type { Hex, RoomEvent } from "./model.js";
import type { DocRecord, RoomReader } from "./verify.js";

/** eth_getLogs on the diana gateway accepts at most 10,000 blocks per call; stay well inside it. */
const SPAN = 9_000n;
const MAX_WINDOWS = 400;

export type Client = PublicClient;

export function makeClient(evmRpc: string): Client {
  return createPublicClient({ transport: http(evmRpc, { fetchOptions: { redirect: "error" } }) });
}

const eventItems = ROOM_ABI.filter((i) => i.type === "event");

export async function readRoomEvents(
  client: Client,
  contract: Hex,
  fromBlock: bigint,
  toBlock: bigint,
  onProgress?: (done: number, total: number) => void,
): Promise<RoomEvent[]> {
  if (fromBlock > toBlock) return [];
  const total = Number((toBlock - fromBlock) / SPAN) + 1;
  if (total > MAX_WINDOWS) {
    throw new Error(
      `range of ${total} windows is too large; set a later start block (at most ${MAX_WINDOWS * Number(SPAN)} blocks)`,
    );
  }
  const out: RoomEvent[] = [];
  let done = 0;
  for (let start = fromBlock; start <= toBlock; start += SPAN) {
    const end = start + SPAN - 1n > toBlock ? toBlock : start + SPAN - 1n;
    const logs = await client.getLogs({
      address: contract,
      events: eventItems,
      fromBlock: start,
      toBlock: end,
    });
    for (const l of logs) {
      if (l.blockNumber === null || l.logIndex === null || l.transactionHash === null) continue; // pending logs
      const pos = { blockNumber: l.blockNumber, logIndex: l.logIndex, txHash: l.transactionHash };
      const a = l.args as Record<string, unknown>;
      switch (l.eventName) {
        case "DocumentRegistered":
          out.push({
            kind: "DocumentRegistered",
            docId: a.docId as Hex,
            uploader: a.uploader as Hex,
            manifestHash: a.manifestHash as Hex,
            bodyHash: a.bodyHash as Hex,
            uri: a.uri as string,
            memberSetDigest: a.memberSetDigest as Hex,
            epoch: a.epoch as bigint,
            ...pos,
          });
          break;
        case "GrantIssued":
          out.push({
            kind: "GrantIssued",
            docId: a.docId as Hex,
            recipient: a.recipient as Hex,
            bodyHash: a.bodyHash as Hex,
            uri: a.uri as string,
            epoch: a.epoch as bigint,
            expiry: a.expiry as bigint,
            ...pos,
          });
          break;
        case "Accessed":
          out.push({
            kind: "Accessed",
            docId: a.docId as Hex,
            recipient: a.recipient as Hex,
            bodyHash: a.bodyHash as Hex,
            epoch: a.epoch as bigint,
            ...pos,
          });
          break;
        case "Revoked":
          out.push({
            kind: "Revoked",
            docId: a.docId as Hex,
            recipient: a.recipient as Hex,
            epoch: a.epoch as bigint,
            ...pos,
          });
          break;
      }
    }
    onProgress?.(++done, total);
  }
  return out;
}

/** Live status from the contract itself: hasAccess, not getGrant. */
export async function readHasAccess(
  client: Client,
  contract: Hex,
  docId: Hex,
  who: Hex,
): Promise<boolean> {
  return client.readContract({
    address: contract,
    abi: ROOM_ABI,
    functionName: "hasAccess",
    args: [docId, who],
  });
}

export async function readBlockTimes(
  client: Client,
  blocks: readonly bigint[],
): Promise<Map<bigint, bigint>> {
  const out = new Map<bigint, bigint>();
  const todo = [...new Set(blocks)].slice(-60); // newest 60 distinct blocks keep the gateway happy
  for (let i = 0; i < todo.length; i += 6) {
    await Promise.all(
      todo.slice(i, i + 6).map(async (n) => {
        try {
          out.set(n, (await client.getBlock({ blockNumber: n })).timestamp);
        } catch {
          // a missing timestamp only costs the time column
        }
      }),
    );
  }
  return out;
}

export function roomReader(client: Client, contract: Hex): RoomReader {
  return {
    async getDocument(docId): Promise<DocRecord | null> {
      try {
        const [uploader, manifestHash, bodyHash, uri, memberSetDigest, epoch] =
          await client.readContract({
            address: contract,
            abi: ROOM_ABI,
            functionName: "getDocument",
            args: [docId],
          });
        return {
          uploader,
          manifestHash: hexToBytes(manifestHash),
          bodyHash: hexToBytes(bodyHash),
          uri,
          memberSetDigest: hexToBytes(memberSetDigest),
          epoch,
        };
      } catch (err) {
        if (err instanceof BaseError) {
          const revert = err.walk((e) => e instanceof ContractFunctionRevertedError);
          if (
            revert instanceof ContractFunctionRevertedError &&
            revert.data?.errorName === "UnknownDocument"
          )
            return null;
        }
        throw err; // an RPC failure is never "this document is not registered"
      }
    },
  };
}
