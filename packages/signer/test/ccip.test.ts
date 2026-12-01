import { readdirSync, readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { createPublicClient, encodeErrorResult, type Hex, http, parseAbi } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { evmPublicClient } from "../src/clients.js";
import { chainFor } from "../src/evm.js";
import { viemRoomChain } from "../src/room.js";

// EIP-3668 (CCIP-Read): a node can answer eth_call with an OffchainLookup revert naming a URL, and viem follows it
// unless told not to. These tests run a loopback "evil gateway" and a loopback "lookup target": the target must
// never be contacted.

const CONTRACT = `0x${"20".repeat(20)}` as Hex;
const LOOKUP_ABI = parseAbi([
  "error OffchainLookup(address sender, string[] urls, bytes callData, bytes4 callbackFunction, bytes extraData)",
]);

let node: Server;
let target: Server;
let nodeUrl = "";
let targetHits = 0;
let calls = 0;

beforeAll(async () => {
  target = createServer((_req, res) => {
    targetHits++;
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ data: "0x" }));
  });
  await new Promise<void>((r) => target.listen(0, "127.0.0.1", r));
  const targetUrl = `http://127.0.0.1:${(target.address() as AddressInfo).port}/{sender}/{data}.json`;

  node = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => {
      body += c;
    });
    req.on("end", () => {
      const q = JSON.parse(body) as { id: number; method: string };
      calls++;
      res.writeHead(200, { "content-type": "application/json" });
      if (q.method === "eth_call") {
        // revert with OffchainLookup pointing at the target
        const data = encodeErrorResult({
          abi: LOOKUP_ABI,
          errorName: "OffchainLookup",
          args: [CONTRACT, [targetUrl], "0x1234", "0x12345678", "0x"],
        });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: q.id,
            error: { code: 3, message: "execution reverted", data },
          }),
        );
      } else if (q.method === "eth_chainId") {
        res.end(JSON.stringify({ jsonrpc: "2.0", id: q.id, result: "0x2648" }));
      } else {
        res.end(
          JSON.stringify({ jsonrpc: "2.0", id: q.id, error: { code: -32601, message: "no" } }),
        );
      }
    });
  });
  await new Promise<void>((r) => node.listen(0, "127.0.0.1", r));
  nodeUrl = `http://127.0.0.1:${(node.address() as AddressInfo).port}`;
});
afterAll(async () => {
  await new Promise<void>((r) => node.close(() => r()));
  await new Promise<void>((r) => target.close(() => r()));
});

const NET = () => ({
  chainId: "qorechain-diana",
  rest: "https://r.invalid",
  rpc: "https://p.invalid",
  evmRpc: nodeUrl,
});
const READ_ABI = parseAbi(["function ping() view returns (bytes)"]);

describe("SEC-01: the signer never follows an OffchainLookup (CCIP-Read)", () => {
  it("CONTROL: a default viem client WOULD follow it to the node's chosen URL (so this test can fail)", async () => {
    targetHits = 0;
    const c = createPublicClient({
      chain: chainFor(NET()),
      transport: http(nodeUrl, { retryCount: 0 }),
    });
    await c
      .readContract({ address: CONTRACT, abi: READ_ABI, functionName: "ping" })
      .catch(() => {});
    expect(targetHits).toBeGreaterThan(0);
  });

  it("evmPublicClient refuses it: the lookup URL is never contacted", async () => {
    targetHits = 0;
    const c = evmPublicClient(NET(), chainFor(NET()));
    await expect(
      c.readContract({ address: CONTRACT, abi: READ_ABI, functionName: "ping" }),
    ).rejects.toThrow();
    expect(targetHits).toBe(0);
  });

  it("the room reader (getDocument / hasAccess) does not follow it either", async () => {
    targetHits = 0;
    calls = 0;
    const room = viemRoomChain(NET(), CONTRACT);
    await expect(room.getDocument(new Uint8Array(32))).rejects.toThrow();
    await expect(room.hasAccess(new Uint8Array(32), `0x${"11".repeat(20)}`)).rejects.toThrow();
    expect(targetHits).toBe(0);
    expect(calls).toBeGreaterThan(0);
  });

  it("no source file builds a public client except src/clients.ts", () => {
    const dir = fileURLToPath(new URL("../src/", import.meta.url));
    const offenders = readdirSync(dir)
      .filter((f) => f.endsWith(".ts") && f !== "clients.ts")
      .filter((f) => /createPublicClient\s*\(/.test(readFileSync(`${dir}${f}`, "utf8")));
    expect(offenders).toEqual([]);
  });
});
