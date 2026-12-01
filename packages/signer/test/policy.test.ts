import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { readAccount, readBalance } from "../src/chain.js";
import type { Network } from "../src/config.js";
import { fetchJson, safeFetch, timing } from "../src/http.js";
import { assertDianaEndpoints } from "../src/net.js";
import { evmTransport, NETWORK_POLICY } from "../src/policy.js";

const NET: Network = {
  chainId: "qorechain-diana",
  rest: "https://rest.invalid",
  rpc: "https://rpc.invalid",
  evmRpc: "https://evm.invalid",
};
const ADDR = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
const realSleep = timing.sleep;
const realTimeout = timing.requestTimeoutMs;
afterEach(() => {
  timing.sleep = realSleep;
  timing.requestTimeoutMs = realTimeout;
  vi.unstubAllGlobals();
});
const noWait = () => {
  const waits: number[] = [];
  timing.sleep = async (ms) => {
    waits.push(ms);
  };
  return waits;
};
const res = (status: number, body: string) => new Response(body, { status });

describe("the policy numbers are the documented ones", () => {
  it("15 s per request, 3 attempts, 400 ms doubling, 60 s / 1.5 s inclusion wait", () => {
    expect(NETWORK_POLICY).toEqual({
      requestTimeoutMs: 15_000,
      attempts: 3,
      baseDelayMs: 400,
      inclusionTimeoutMs: 60_000,
      inclusionPollMs: 1_500,
    });
    expect(Object.isFrozen(NETWORK_POLICY)).toBe(true);
  });

  it("viem: reads use the same timeout and 2 retries after 400 ms; a send is never retried", () => {
    const reads = evmTransport("https://evm.invalid")({ chain: undefined }).config;
    expect(reads).toMatchObject({ timeout: 15_000, retryCount: 2, retryDelay: 400 });
    const send = evmTransport("https://evm.invalid", { retry: false })({ chain: undefined }).config;
    expect(send).toMatchObject({ timeout: 15_000, retryCount: 0 });
  });
});

describe("safeFetch: one timeout for everything that goes through it, including the SDK's calls", () => {
  let server: Server;
  let url = "";
  beforeAll(async () => {
    // accepts the connection and never answers: the stalled gateway of audit finding S-04
    server = createServer(() => {});
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  });
  afterAll(() => {
    server.closeAllConnections();
    return new Promise<void>((r) => server.close(() => r()));
  });

  it("a stalled server is aborted by the timeout instead of hanging", async () => {
    timing.requestTimeoutMs = 150;
    const t = Date.now();
    await expect(safeFetch(url)).rejects.toMatchObject({ name: "TimeoutError" });
    expect(Date.now() - t).toBeLessThan(5_000);
  });

  it("a caller's own abort signal (the SDK passes one) still works, and so does the timeout", async () => {
    timing.requestTimeoutMs = 5_000;
    const c = new AbortController();
    const p = safeFetch(url, { signal: c.signal });
    setTimeout(() => c.abort(new Error("caller gave up")), 50);
    await expect(p).rejects.toThrow(/caller gave up/);
  });

  it("redirects are still refused", async () => {
    const f = vi.fn(async (_u: unknown, init?: RequestInit) => {
      expect(init?.redirect).toBe("error");
      return res(200, "{}");
    });
    vi.stubGlobal("fetch", f);
    await safeFetch("https://x.invalid/");
    expect(f).toHaveBeenCalledOnce();
  });
});

describe("fetchJson: the policy's retries for idempotent reads", () => {
  it("retries a 503 twice (400 ms, 800 ms) and returns the success", async () => {
    const waits = noWait();
    const f = vi
      .fn()
      .mockResolvedValueOnce(res(503, "too many concurrent requests\n"))
      .mockResolvedValueOnce(res(502, "<html>"))
      .mockResolvedValueOnce(res(200, '{"a":1}'));
    const out = await fetchJson(f as never, "https://x.invalid/");
    expect(out).toMatchObject({ status: 200, json: { a: 1 } });
    expect(f).toHaveBeenCalledTimes(3);
    expect(waits).toEqual([400, 800]);
  });

  it("does not retry what is not transient: 404 and 400 come straight back for the caller to judge", async () => {
    const waits = noWait();
    const f = vi.fn(async () => res(404, '{"message":"not found"}'));
    expect((await fetchJson(f as never, "https://x.invalid/")).status).toBe(404);
    expect(f).toHaveBeenCalledTimes(1);
    expect(waits).toEqual([]);
  });

  it("a status that stays transient after the last attempt is returned, not hidden", async () => {
    noWait();
    const f = vi.fn(async () => res(503, "down"));
    expect((await fetchJson(f as never, "https://x.invalid/")).status).toBe(503);
    expect(f).toHaveBeenCalledTimes(3);
  });

  it("a thrown network error is retried and then becomes NETWORK_UNAVAILABLE", async () => {
    noWait();
    const f = vi.fn(async () => {
      throw new TypeError("fetch failed");
    });
    await expect(fetchJson(f as never, "https://x.invalid/")).rejects.toMatchObject({
      code: "NETWORK_UNAVAILABLE",
    });
    expect(f).toHaveBeenCalledTimes(3);
  });

  it("a non-JSON body is `json: undefined`, never a throw", async () => {
    const f = vi.fn(async () => res(200, "<html>proxy page</html>"));
    const out = await fetchJson(f as never, "https://x.invalid/");
    expect(out.json).toBeUndefined();
    expect(out.text).toMatch(/proxy page/);
  });
});

describe("chain reads on top of it (audit S-23: a 200 that is not JSON no longer crashes)", () => {
  it("an account lookup that returns HTML is NETWORK_UNAVAILABLE, not a TypeError", async () => {
    const f = vi.fn(async () => res(200, "<html>captive portal</html>"));
    await expect(readAccount(NET, ADDR, f as never)).rejects.toMatchObject({
      code: "NETWORK_UNAVAILABLE",
    });
  });

  it("a balance answer without a usable amount is NETWORK_UNAVAILABLE, never silently 0", async () => {
    for (const body of ["<html>", "{}", '{"balance":{}}', '{"balance":{"amount":"12x"}}']) {
      const f = vi.fn(async () => res(200, body));
      await expect(readBalance(NET, ADDR, f as never), body).rejects.toMatchObject({
        code: "NETWORK_UNAVAILABLE",
      });
    }
    const ok = vi.fn(async () => res(200, '{"balance":{"denom":"uqor","amount":"1500000"}}'));
    expect(await readBalance(NET, ADDR, ok as never)).toBe(1_500_000n);
  });

  it("a missing account is null (404), and an unreachable node is retried then an error", async () => {
    noWait();
    expect(await readAccount(NET, ADDR, vi.fn(async () => res(404, "{}")) as never)).toBeNull();
    const down = vi.fn(async () => res(503, "down"));
    await expect(readAccount(NET, ADDR, down as never)).rejects.toMatchObject({
      code: "NETWORK_UNAVAILABLE",
    });
    expect(down).toHaveBeenCalledTimes(3);
  });

  it("the endpoint check survives one 503 and still refuses a chain that is not diana", async () => {
    noWait();
    const diana = (url: string) =>
      url.includes("node_info")
        ? res(200, '{"default_node_info":{"network":"qorechain-diana"}}')
        : url.includes("/status")
          ? res(200, '{"result":{"node_info":{"network":"qorechain-diana"}}}')
          : res(200, '{"result":"0x2648"}');
    let first = true;
    const flaky = vi.fn(async (u: unknown) => {
      if (first && String(u).includes("node_info")) {
        first = false;
        return res(503, "busy");
      }
      return diana(String(u));
    });
    await expect(assertDianaEndpoints(NET, flaky as never)).resolves.toBeUndefined();
    const wrong = vi.fn(async (u: unknown) =>
      String(u).includes("node_info")
        ? res(200, '{"default_node_info":{"network":"qorechain-vladi"}}')
        : diana(String(u)),
    );
    await expect(assertDianaEndpoints(NET, wrong as never)).rejects.toMatchObject({
      code: "NETWORK_REFUSED",
    });
  });
});
