import { describe, expect, it } from "vitest";
import {
  type Client,
  ensureDiana,
  readHasAccess,
  readRoomEvents,
  roomReader,
} from "../src/chain.js";
import type { Hex } from "../src/model.js";

const CONTRACT = `0x${"20".repeat(20)}` as Hex;
const DOC = `0x${"d0".repeat(32)}` as Hex;

/** A fake RPC client that only knows its chain id and counts every other call. */
function fake(chainId: number | Error) {
  const calls: string[] = [];
  const client = {
    getChainId: async () => {
      calls.push("getChainId");
      if (chainId instanceof Error) throw chainId;
      return chainId;
    },
    getLogs: async () => {
      calls.push("getLogs");
      return [];
    },
    readContract: async () => {
      calls.push("readContract");
      return false;
    },
    getBlock: async () => {
      calls.push("getBlock");
      return { timestamp: 1n };
    },
  };
  return { client: client as unknown as Client, calls };
}

describe("every read path is guarded by the chain id check", () => {
  it("diana (9800) passes and the answer is cached per client", async () => {
    const { client, calls } = fake(9800);
    await ensureDiana(client);
    await ensureDiana(client);
    expect(calls.filter((c) => c === "getChainId")).toHaveLength(1);
  });

  it("any other chain is refused by logs, hasAccess and the Verify reader alike, without touching the contract", async () => {
    const { client, calls } = fake(9801);
    await expect(readRoomEvents(client, CONTRACT, 1n, 2n)).rejects.toThrow(/9801.*diana/);
    await expect(readHasAccess(client, CONTRACT, DOC, CONTRACT)).rejects.toThrow(/9801/);
    await expect(roomReader(client, CONTRACT).getDocument(DOC)).rejects.toThrow(/9801/);
    expect(calls.filter((c) => c !== "getChainId")).toEqual([]);
  });

  it("a failed check is not cached: after a transient RPC error the next read tries again", async () => {
    let n = 0;
    const calls: string[] = [];
    const client = {
      getChainId: async () => {
        if (++n === 1) throw new Error("503");
        return 9800;
      },
      readContract: async () => {
        calls.push("readContract");
        return true;
      },
    } as unknown as Client;
    await expect(readHasAccess(client, CONTRACT, DOC, CONTRACT)).rejects.toThrow(/503/);
    expect(await readHasAccess(client, CONTRACT, DOC, CONTRACT)).toBe(true);
    expect(n).toBe(2);
  });
});
