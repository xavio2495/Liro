import { createHash } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import {
  type Cidr,
  inCidr,
  parseCidr,
  parseIp,
  resolveClient,
  toClientId,
} from "../src/clientip.js";
import { ConfigError, parseConfig } from "../src/config.js";
import { leadingZeroBits, requiredBits, solve } from "../src/pow.js";
import { bytes, type Harness, makeHarness } from "./support/harness.js";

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
const client = (ip: string) => toClientId(parseIp(ip) as NonNullable<ReturnType<typeof parseIp>>);

/** One blob init from a given peer address. */
const init = (h: Harness, peer: string, size = 100, extra: Record<string, unknown> = {}) =>
  h.call("POST", "/v1/uploads", {
    headers: { "x-test-peer": peer },
    body: { blobs: [{ role: "body", size, deleteVerifier: "a".repeat(64) }], ...extra },
  });

describe("client address", () => {
  it("normalises IPv4, IPv6 and IPv4-mapped IPv6, and groups them for quotas", () => {
    expect(client("203.0.113.9")).toMatchObject({
      ip: "203.0.113.9",
      key: "203.0.113.9",
      aggregate: "4/24:203.0.113",
    });
    expect(client("::ffff:203.0.113.9").key).toBe("203.0.113.9");
    const a = client("2001:db8:1:2:aaaa::1");
    const b = client("2001:db8:1:2:bbbb::7"); // same /64
    const c = client("2001:db8:1:3::1"); // other /64, same /48
    const d = client("2001:db8:2::1"); // other /48
    expect(a.key).toBe(b.key);
    expect(a.key).not.toBe(c.key);
    expect(a.aggregate).toBe(c.aggregate);
    expect(a.aggregate).not.toBe(d.aggregate);
    expect(parseIp("2001:db8::1%eth0")?.v).toBe(6);
    for (const bad of [
      "",
      "999.1.1.1",
      "1.2.3",
      "not-an-ip",
      "1:2:3:4:5:6:7:8:9",
      "::1::2",
      "gggg::1",
    ]) {
      expect(parseIp(bad), bad).toBeNull();
    }
  });

  it("matches CIDR ranges exactly", () => {
    const inside = (ip: string, cidr: string) =>
      inCidr(parseIp(ip) as NonNullable<ReturnType<typeof parseIp>>, parseCidr(cidr) as Cidr);
    expect(inside("10.200.1.1", "10.0.0.0/8")).toBe(true);
    expect(inside("11.0.0.1", "10.0.0.0/8")).toBe(false);
    expect(inside("192.0.2.255", "192.0.2.0/24")).toBe(true);
    expect(inside("192.0.3.0", "192.0.2.0/24")).toBe(false);
    expect(inside("10.0.0.1", "10.0.0.1")).toBe(true); // a bare address is a /32
    expect(inside("10.0.0.2", "10.0.0.1")).toBe(false);
    expect(inside("2001:db8:ffff::1", "2001:db8::/32")).toBe(true);
    expect(inside("2001:db9::1", "2001:db8::/32")).toBe(false);
    expect(inside("10.0.0.1", "2001:db8::/32")).toBe(false); // families never mix
    expect(inside("172.17.0.1", "172.16.0.0/12")).toBe(true);
    expect(inside("172.32.0.1", "172.16.0.0/12")).toBe(false);
    expect(parseCidr("10.0.0.0/33")).toBeNull();
    expect(parseCidr("2001:db8::/129")).toBeNull();
    expect(parseCidr("nonsense")).toBeNull();
  });

  it("ignores X-Forwarded-For unless the peer is a trusted proxy (empty list fails closed)", () => {
    expect(resolveClient("203.0.113.9", "1.1.1.1", []).ip).toBe("203.0.113.9");
    expect(resolveClient("203.0.113.9", "1.1.1.1", cidrs("10.0.0.0/8")).ip).toBe("203.0.113.9");
    expect(resolveClient("10.1.2.3", "1.1.1.1", []).ip).toBe("10.1.2.3");
    expect(resolveClient(undefined, "1.1.1.1", cidrs("10.0.0.0/8")).ip).toBe("0.0.0.0");
    expect(resolveClient("garbage", undefined, []).ip).toBe("0.0.0.0");
  });

  it("takes the right-most hop that is not a trusted proxy, so a spoofed left side is worthless", () => {
    const trusted = cidrs("10.0.0.0/8", "192.0.2.0/24");
    expect(resolveClient("10.0.0.1", "203.0.113.7", trusted).ip).toBe("203.0.113.7");
    expect(resolveClient("10.0.0.1", "6.6.6.6, 203.0.113.7", trusted).ip).toBe("203.0.113.7"); // client spoofed 6.6.6.6
    expect(resolveClient("10.0.0.1", "6.6.6.6, 203.0.113.7, 192.0.2.8", trusted).ip).toBe(
      "203.0.113.7",
    ); // two proxies
    expect(resolveClient("10.0.0.1", "10.9.9.9", trusted).ip).toBe("10.0.0.1"); // only proxies in the chain
    expect(resolveClient("10.0.0.1", "203.0.113.7, not-an-ip", trusted).ip).toBe("10.0.0.1"); // malformed: no guessing
    expect(resolveClient("10.0.0.1", undefined, trusted).ip).toBe("10.0.0.1");
  });

  it("rejects an invalid TRUSTED_PROXIES entry at start", () => {
    expect(() => parseConfig({ LIRO_PROFILE: "dev", TRUSTED_PROXIES: "10.0.0.0/8,oops" })).toThrow(
      ConfigError,
    );
    expect(
      parseConfig({ LIRO_PROFILE: "dev", TRUSTED_PROXIES: "10.0.0.0/8, 2001:db8::/32" })
        .trustedCidrs,
    ).toHaveLength(2);
  });
});

describe("upload quotas", () => {
  it("limits uploads per client per hour, per client only, and frees the window after an hour", async () => {
    const h = mk({ ANON_UPLOADS_PER_HOUR: "3" });
    for (let i = 0; i < 3; i++) expect((await init(h, "203.0.113.1")).status).toBe(201);
    const over = await init(h, "203.0.113.1");
    expect(over.status).toBe(429);
    expect(over.json.error.code).toBe("QUOTA_EXCEEDED");
    expect(Number(over.headers.get("retry-after"))).toBeGreaterThan(0);
    expect((await init(h, "198.18.0.1")).status).toBe(201); // another client is unaffected
    h.clock.advance(3601);
    expect((await init(h, "203.0.113.1")).status).toBe(201);
  });

  it("limits daily bytes per client", async () => {
    const h = mk({ ANON_BYTES_PER_DAY: "1000" });
    expect((await init(h, "203.0.113.1", 600)).status).toBe(201);
    expect((await init(h, "203.0.113.1", 600)).json.error.message).toContain("daily volume");
    h.clock.advance(86_401);
    expect((await init(h, "203.0.113.1", 600)).status).toBe(201);
  });

  it("does not let an attacker multiply quotas by rotating IPv6 /64s inside one /48, or IPv4 inside one /24", async () => {
    const h = mk({ ANON_UPLOADS_PER_HOUR: "2", AGGREGATE_MULTIPLIER: "2" });
    const ok = [
      await init(h, "2001:db8:1:1::1"),
      await init(h, "2001:db8:1:1::2"), // same /64: now at the per-client limit
      await init(h, "2001:db8:1:2::1"),
      await init(h, "2001:db8:1:2::2"),
    ];
    expect(ok.map((r) => r.status)).toEqual([201, 201, 201, 201]); // 4 = the /48's allowance (2 x 2)
    expect((await init(h, "2001:db8:1:3::1")).status).toBe(429); // a fresh /64, but the /48 is spent
    expect((await init(h, "2001:db8:9::1")).status).toBe(201); // another /48 is fine

    for (let i = 1; i <= 4; i++) expect((await init(h, `192.0.2.${i * 10}`)).status).toBe(201);
    expect((await init(h, "192.0.2.99")).status).toBe(429); // the /24 is spent
    expect((await init(h, "192.0.3.1")).status).toBe(201);
  });

  it("caps unfinished uploads and unfinished bytes per client, and frees them when an upload ends", async () => {
    const h = mk({ ANON_OPEN_UPLOADS: "2", ANON_PENDING_BYTES: "1000" });
    const a = await init(h, "203.0.113.1", 100);
    await init(h, "203.0.113.1", 100);
    expect((await init(h, "203.0.113.1", 100)).json.error.message).toContain("unfinished uploads");
    await h.call("DELETE", `/v1/uploads/${a.json.uploadId}`, { bearer: a.json.uploadCap });
    expect((await init(h, "203.0.113.1", 100)).status).toBe(201);

    const big = mk({ ANON_PENDING_BYTES: "1000" });
    expect((await init(big, "203.0.113.1", 800)).status).toBe(201);
    expect((await init(big, "203.0.113.1", 800)).json.error.message).toContain("unfinished bytes");
  });

  it("has a global bucket across all clients", async () => {
    const h = mk({ GLOBAL_UPLOADS_PER_MINUTE: "2" });
    expect((await init(h, "203.0.113.1")).status).toBe(201);
    expect((await init(h, "198.18.0.1")).status).toBe(201);
    expect((await init(h, "192.0.2.1")).status).toBe(429);
    h.clock.advance(61);
    expect((await init(h, "192.0.2.1")).status).toBe(201);
  });

  it("is not fooled by a forged X-Forwarded-For from an untrusted peer, and honours it from a trusted proxy", async () => {
    const h = mk({ ANON_UPLOADS_PER_HOUR: "1" });
    const spoof = (xff: string) =>
      h.call("POST", "/v1/uploads", {
        headers: { "x-test-peer": "203.0.113.1", "x-forwarded-for": xff },
        body: { blobs: [{ role: "body", size: 10, deleteVerifier: "a".repeat(64) }] },
      });
    expect((await spoof("1.1.1.1")).status).toBe(201);
    expect((await spoof("2.2.2.2")).status).toBe(429); // same socket, new claimed address: still the same client

    const t = mk({ ANON_UPLOADS_PER_HOUR: "1", TRUSTED_PROXIES: "10.0.0.0/8" });
    const viaProxy = (xff: string) =>
      t.call("POST", "/v1/uploads", {
        headers: { "x-test-peer": "10.0.0.5", "x-forwarded-for": xff },
        body: { blobs: [{ role: "body", size: 10, deleteVerifier: "a".repeat(64) }] },
      });
    expect((await viaProxy("203.0.113.50")).status).toBe(201);
    expect((await viaProxy("203.0.113.50")).status).toBe(429);
    expect((await viaProxy("6.6.6.6, 203.0.113.51")).status).toBe(201); // a different real client behind the proxy
  });

  it("keeps the client tag only while the upload is open, and rotates it daily", async () => {
    const h = mk();
    const a = await init(h, "203.0.113.1");
    const open = await h.gw.store.getUpload(a.json.uploadId);
    expect(open?.ipKey).toMatch(/^[0-9a-f]{16}$/);
    expect(JSON.stringify(open)).not.toContain("203.0.113.1");
    await h.call("DELETE", `/v1/uploads/${a.json.uploadId}`, { bearer: a.json.uploadCap });
    expect((await h.gw.store.getUpload(a.json.uploadId))?.ipKey).toBeNull();

    const b = await init(h, "203.0.113.1");
    const tagToday = (await h.gw.store.getUpload(b.json.uploadId))?.ipKey;
    h.clock.advance(86_400);
    const c = await init(h, "203.0.113.1");
    expect((await h.gw.store.getUpload(c.json.uploadId))?.ipKey).not.toBe(tagToday);
  });
});

describe("capacity pools", () => {
  it("refuses anonymous drops at 90% of the anonymous share and lets them back in once space is freed", async () => {
    const h = mk({ MAX_TOTAL_BYTES: "10000", ANON_POOL_PERCENT: "50" }); // anonymous pool 5000 B, closes at 4500
    const first = await init(h, "203.0.113.1", 3000);
    expect(first.status).toBe(201);
    const full = await init(h, "198.18.0.1", 2000);
    expect(full.status).toBe(429);
    expect(full.json.error.message).toContain("capacity");
    await h.call("DELETE", `/v1/uploads/${first.json.uploadId}`, { bearer: first.json.uploadCap });
    expect((await init(h, "198.18.0.1", 2000)).status).toBe(201);
  });
});

describe("public throttle", () => {
  it("limits cheap public requests per client and per aggregate", async () => {
    const h = mk({ PUBLIC_REQUESTS_PER_MINUTE: "3", AGGREGATE_MULTIPLIER: "2" });
    const get = (peer: string) => h.call("GET", "/v1/config", { headers: { "x-test-peer": peer } });
    for (let i = 0; i < 3; i++) expect((await get("203.0.113.1")).status).toBe(200);
    const limited = await get("203.0.113.1");
    expect(limited.status).toBe(429);
    expect(limited.json.error.code).toBe("RATE_LIMITED");
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
    // the /24 allows 6 in total: 3 used by .1, so .2 gets 3 more, then the aggregate is spent
    for (let i = 0; i < 3; i++) expect((await get("203.0.113.2")).status).toBe(200);
    expect((await get("203.0.113.3")).status).toBe(429);
    h.clock.advance(61);
    expect((await get("203.0.113.1")).status).toBe(200);
  });
});

describe("proof of work", () => {
  it("requires a solved, unexpired, untampered, single-use challenge sized to the upload", async () => {
    const h = mk({ POW_BITS: "8", MAX_BLOB_BYTES: String(400 * 1024 * 1024) });
    const peer = "203.0.113.1";
    expect((await init(h, peer)).json.error.code).toBe("POW_REQUIRED");

    const ch = (size: number) =>
      h
        .call("GET", `/v1/pow?size=${size}`)
        .then((r) => r.json as { challenge: string; difficulty: number });
    const c1 = await ch(100);
    expect(c1.difficulty).toBe(8);
    const x1 = solve(c1.challenge, c1.difficulty);
    expect((await init(h, peer, 100, { pow: { challenge: c1.challenge, x: x1 } })).status).toBe(
      201,
    );
    // the same solution cannot be used twice
    expect(
      (await init(h, peer, 100, { pow: { challenge: c1.challenge, x: x1 } })).json.error.message,
    ).toContain("already used");

    // wrong answer
    const c2 = await ch(100);
    let bad = "0";
    while (
      leadingZeroBits(
        Buffer.from(createHash("sha256").update(`${c2.challenge}:${bad}`).digest()),
      ) >= 8
    )
      bad += "0";
    expect(
      (await init(h, peer, 100, { pow: { challenge: c2.challenge, x: bad } })).json.error.message,
    ).toContain("does not solve");

    // tampered challenge (difficulty lowered)
    const c3 = await ch(100);
    const parts = c3.challenge.split(".");
    parts[2] = "1";
    const forged = parts.join(".");
    expect(
      (await init(h, peer, 100, { pow: { challenge: forged, x: solve(forged, 1) } })).json.error
        .code,
    ).toBe("POW_REQUIRED");

    // a cheap challenge cannot be spent on a big upload
    const small = await ch(1);
    const big = 64 * 1024 * 1024; // needs more bits than a 1-byte challenge carries once scaled
    expect(requiredBits(8, 4 * big)).toBe(10);
    expect(
      (
        await init(h, peer, 4 * big, {
          pow: { challenge: small.challenge, x: solve(small.challenge, small.difficulty) },
        })
      ).json.error.message,
    ).toContain("too easy");
    const bigCh = await ch(4 * big);
    expect(bigCh.difficulty).toBe(10);

    // expiry
    const c4 = await ch(100);
    h.clock.advance(301);
    expect(
      (
        await init(h, peer, 100, {
          pow: { challenge: c4.challenge, x: solve(c4.challenge, c4.difficulty) },
        })
      ).json.error.message,
    ).toContain("expired");
  });

  it("counts leading zero bits and scales difficulty with size", () => {
    expect(leadingZeroBits(new Uint8Array([0, 0, 0b0001_0000]))).toBe(19);
    expect(leadingZeroBits(new Uint8Array([0xff]))).toBe(0);
    expect(leadingZeroBits(new Uint8Array([0, 0]))).toBe(16);
    expect(requiredBits(0, 1e12)).toBe(0);
    expect(requiredBits(16, 1)).toBe(16);
    expect(requiredBits(16, 64 * 1024 * 1024)).toBe(16);
    expect(requiredBits(16, 2 * 1024 * 1024 * 1024)).toBe(21);
    expect(requiredBits(30, 1024 ** 4)).toBe(32);
  });

  it("is off when POW_BITS is 0 and advertises itself in the config", async () => {
    const off = mk();
    expect((await init(off, "203.0.113.1")).status).toBe(201);
    expect(
      parseConfig({
        LIRO_PROFILE: "production",
        PUBLIC_BASE_URL: "https://g.example.eu",
        ALLOWED_ORIGINS: "https://a.eu",
        STORAGE: "fs",
        ALLOW_FS_IN_PRODUCTION: "true",
        MAX_TOTAL_BYTES: "1000000000",
      }).abuse.powBits,
    ).toBe(16);
    expect(parseConfig({ LIRO_PROFILE: "dev" }).abuse.powBits).toBe(0);
  });
});

void bytes;
