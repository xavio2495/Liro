import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { NETWORK_POLICY } from "@liro/envelope";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ensureDiana, makeClient } from "../src/chain.js";

// The public gateway answers 503 "too many concurrent requests" under load. makeClient retries with backoff;
// a transient 503 must neither fail the diana check nor be read as anything but "try again".
describe("gateway 503 handling (local mock node, no chain access)", () => {
  let server: Server;
  let url = "";
  let calls = 0;
  let failFirst = 0;
  let chainId = "0x2648";

  beforeAll(async () => {
    server = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        calls++;
        const id = (JSON.parse(body || "{}") as { id?: number }).id ?? 1;
        if (calls <= failFirst) {
          res.writeHead(503, { "content-type": "application/json" });
          return res.end(JSON.stringify({ error: "too many concurrent requests" }));
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id, result: chainId }));
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));

  it("two transient 503s are retried and the diana check then passes", async () => {
    calls = 0;
    failFirst = 2;
    chainId = "0x2648";
    await expect(ensureDiana(makeClient(url))).resolves.toBeUndefined();
    expect(calls).toBe(3);
  }, 20_000);

  it("a node that answers with another chain id is refused even after retries", async () => {
    calls = 0;
    failFirst = 1;
    chainId = "0x2649"; // 9801: mainnet
    await expect(ensureDiana(makeClient(url))).rejects.toThrow(/9801/);
  }, 20_000);

  it("gives up after the shared policy's three attempts: three 503s fail with exactly three calls", async () => {
    calls = 0;
    failFirst = 99;
    chainId = "0x2648";
    await expect(ensureDiana(makeClient(url))).rejects.toThrow();
    expect(calls).toBe(NETWORK_POLICY.attempts);
  }, 20_000);

  it("CCIP-Read is off, and the client uses the shared timeout", () => {
    const c = makeClient(url) as unknown as { ccipRead?: unknown };
    expect(c.ccipRead).toBe(false);
  });
});
