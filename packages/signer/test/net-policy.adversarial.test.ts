import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { readAccount } from "../src/chain.js";
import { SignerError } from "../src/config.js";
import { fetchJson, safeFetch, timing } from "../src/http.js";
import { retryAsync } from "../src/retry.js";

// Reviewer-written probes for the network policy: the per-request timeout covers the whole response, reads are
// retried a bounded number of times, a 200 that is not JSON never passes for data, and a caller's abort wins.

const NET = {
  chainId: "qorechain-diana",
  rest: "https://r.test",
  rpc: "https://p.test",
  evmRpc: "https://e.test",
};
const ADDR = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
const realTimeout = timing.requestTimeoutMs;
const realSleep = timing.sleep;
afterEach(() => {
  timing.requestTimeoutMs = realTimeout;
  timing.sleep = realSleep;
});

const code = async (fn: () => unknown): Promise<string> => {
  try {
    await fn();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${(e as Error).name}`;
  }
  return "OK";
};

describe("safeFetch against a local node that misbehaves", () => {
  let server: Server;
  let base = "";
  const open: Array<() => void> = [];
  beforeAll(async () => {
    server = createServer((req, res) => {
      if (req.url === "/never") {
        open.push(() => res.destroy());
        return; // accept the request and never answer
      }
      if (req.url === "/stall-body") {
        res.writeHead(200, { "content-type": "application/json" });
        res.write('{"a":');
        open.push(() => res.destroy());
        return; // headers sent, body never completes
      }
      if (req.url === "/redirect") {
        res.writeHead(302, { location: "http://127.0.0.1:9/elsewhere" });
        return res.end();
      }
      if (req.url === "/html200") {
        res.writeHead(200, { "content-type": "text/html" });
        return res.end("<html>welcome</html>");
      }
      res.writeHead(200);
      res.end("{}");
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(async () => {
    for (const f of open) f();
    await new Promise<void>((r) => server.close(() => r()));
  });

  it("a node that never answers is cut off at the timeout, not after minutes", async () => {
    timing.requestTimeoutMs = 300;
    const t0 = Date.now();
    await expect(safeFetch(`${base}/never`)).rejects.toThrow();
    expect(Date.now() - t0).toBeLessThan(3000);
  });

  it("the timeout also covers a body that stalls after the headers", async () => {
    timing.requestTimeoutMs = 300;
    const t0 = Date.now();
    const res = await safeFetch(`${base}/stall-body`);
    await expect(res.text()).rejects.toThrow();
    expect(Date.now() - t0).toBeLessThan(3000);
  });

  it("a caller's abort signal still wins over a long timeout", async () => {
    timing.requestTimeoutMs = 60_000;
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 150);
    const t0 = Date.now();
    await expect(safeFetch(`${base}/never`, { signal: ac.signal })).rejects.toThrow();
    expect(Date.now() - t0).toBeLessThan(3000);
  });

  it("a redirect is refused, not followed", async () => {
    await expect(safeFetch(`${base}/redirect`)).rejects.toThrow();
  });

  it("fetchJson: a stalled node becomes NETWORK_UNAVAILABLE after exactly 3 tries", async () => {
    timing.requestTimeoutMs = 200;
    const waits: number[] = [];
    timing.sleep = async (ms) => {
      waits.push(ms);
    };
    expect(await code(() => fetchJson(safeFetch, `${base}/never`))).toBe("NETWORK_UNAVAILABLE");
    expect(waits).toEqual([400, 800]);
  });
});

describe("fetchJson and readAccount treat a 200 that is not data as an error, never as 'no account'", () => {
  const f = (status: number, body: string) =>
    (async () => new Response(body, { status })) as typeof fetch;
  const noWait = () => {
    timing.sleep = async () => {};
  };

  it("200 HTML -> NETWORK_UNAVAILABLE", async () => {
    noWait();
    expect(await code(() => readAccount(NET, ADDR, f(200, "<html>ok</html>")))).toBe(
      "NETWORK_UNAVAILABLE",
    );
  });

  it("200 with an empty body, with {}, and with an account that has no number -> NETWORK_UNAVAILABLE", async () => {
    noWait();
    for (const body of ["", "{}", '{"account":{}}', '{"account":null}']) {
      expect(await code(() => readAccount(NET, ADDR, f(200, body))), body).toBe(
        "NETWORK_UNAVAILABLE",
      );
    }
  });

  it("a 404 is 'does not exist yet' (null), and a 5xx or 429 is an error after bounded retries", async () => {
    noWait();
    expect(
      await readAccount(NET, ADDR, f(404, '{"code":5,"message":"account not found"}')),
    ).toBeNull();
    for (const status of [500, 502, 503, 429, 408]) {
      expect(await code(() => readAccount(NET, ADDR, f(status, "{}"))), String(status)).toBe(
        "NETWORK_UNAVAILABLE",
      );
    }
  });

  it("5xx reads are tried exactly 3 times, then returned; a 4xx is not retried at all", async () => {
    noWait();
    let calls = 0;
    const counting = ((_u: unknown) => {
      calls++;
      return Promise.resolve(new Response("{}", { status: 503 }));
    }) as unknown as typeof fetch;
    await fetchJson(counting, "https://x.test/a");
    expect(calls).toBe(3);
    calls = 0;
    const bad = ((_u: unknown) => {
      calls++;
      return Promise.resolve(new Response("{}", { status: 400 }));
    }) as unknown as typeof fetch;
    await fetchJson(bad, "https://x.test/a");
    expect(calls).toBe(1);
  });
});

describe("retryAsync", () => {
  it("never retries a result the predicate calls final, and stops at the attempt limit", async () => {
    let n = 0;
    const out = await retryAsync(
      async () => ++n,
      () => false,
      { attempts: 5, baseDelayMs: 1, sleep: async () => {} },
    );
    expect(out).toBe(1);
    n = 0;
    const last = await retryAsync(
      async () => ++n,
      () => true,
      { attempts: 3, baseDelayMs: 1, sleep: async () => {} },
    );
    expect(last).toBe(3);
  });

  it("an exception inside the attempt function is not swallowed", async () => {
    await expect(
      retryAsync(
        async () => {
          throw new Error("boom");
        },
        () => true,
        { attempts: 3, baseDelayMs: 1, sleep: async () => {} },
      ),
    ).rejects.toThrow("boom");
  });
});
