import { afterEach, describe, expect, it } from "vitest";
import { type Cidr, parseCidr, resolveClient } from "../src/clientip.js";
import { solve } from "../src/pow.js";
import { type Harness, makeHarness } from "./support/harness.js";

// Regression tests for the abuse controls (quotas under concurrency, PoW spent only on admission, proxy address forms with a port).
const live: Harness[] = [];
const mk = (env: Record<string, string> = {}): Harness => {
  const h = makeHarness({ env });
  live.push(h);
  return h;
};
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});
const cidrs = (...s: string[]): Cidr[] => s.map((x) => parseCidr(x) as Cidr);

const init = (h: Harness, peer: string, size = 100, extra: Record<string, unknown> = {}) =>
  h.call("POST", "/v1/uploads", {
    headers: { "x-test-peer": peer },
    body: { blobs: [{ role: "body", size, deleteVerifier: "a".repeat(64) }], ...extra },
  });

describe("quotas under concurrency", () => {
  it("20 parallel inits from one client never exceed the hourly limit", async () => {
    const h = mk({ ANON_UPLOADS_PER_HOUR: "3" });
    const r = await Promise.all(Array.from({ length: 20 }, () => init(h, "203.0.113.1")));
    expect(
      r.filter((x) => x.status === 201).length,
      "admitted past the limit of 3",
    ).toBeLessThanOrEqual(3);
  });

  it("parallel inits cannot exceed the unfinished-upload cap", async () => {
    const h = mk({ ANON_UPLOADS_PER_HOUR: "1000", ANON_OPEN_UPLOADS: "2" });
    const r = await Promise.all(Array.from({ length: 20 }, () => init(h, "203.0.113.2")));
    expect(r.filter((x) => x.status === 201).length, "open uploads admitted").toBeLessThanOrEqual(
      2,
    );
  });

  it("parallel inits cannot exceed the daily byte limit", async () => {
    const h = mk({ ANON_BYTES_PER_DAY: "1000", ANON_UPLOADS_PER_HOUR: "1000" });
    const r = await Promise.all(Array.from({ length: 20 }, () => init(h, "203.0.113.3", 600)));
    expect(
      r.filter((x) => x.status === 201).length,
      "600-byte uploads admitted",
    ).toBeLessThanOrEqual(1);
  });
});

describe("proof of work is not spent by a quota refusal", () => {
  it("a solved challenge refused for QUOTA_EXCEEDED is refused again for the quota, not for being used", async () => {
    const h = mk({ POW_BITS: "4", ANON_UPLOADS_PER_HOUR: "1" });
    const peer = "203.0.113.4";
    const ch = async () =>
      (await h.call("GET", "/v1/pow?size=100")).json as { challenge: string; difficulty: number };
    const c1 = await ch();
    expect(
      (
        await init(h, peer, 100, {
          pow: { challenge: c1.challenge, x: solve(c1.challenge, c1.difficulty) },
        })
      ).status,
    ).toBe(201);
    const c2 = await ch();
    const pow2 = { challenge: c2.challenge, x: solve(c2.challenge, c2.difficulty) };
    expect((await init(h, peer, 100, { pow: pow2 })).json.error.code).toBe("QUOTA_EXCEEDED");
    const retry = await init(h, peer, 100, { pow: pow2 });
    expect(retry.json.error.code, "the work was consumed by the first refusal").toBe(
      "QUOTA_EXCEEDED",
    );
  });
});

describe("forwarded-address forms that real proxies send", () => {
  const trusted = cidrs("10.0.0.0/8");
  it("a hop with a port ('203.0.113.7:5555', as some load balancers write it) is read as the client, not the proxy", () => {
    expect(resolveClient("10.0.0.1", "203.0.113.7:5555", trusted).ip).toBe("203.0.113.7");
  });
  it("a bracketed IPv6 hop with a port is read as the client", () => {
    expect(resolveClient("10.0.0.1", "[2001:db8::7]:443", trusted).ip).toBe("2001:db8:0:0:0:0:0:7");
  });
});
