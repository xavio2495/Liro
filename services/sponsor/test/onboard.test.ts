import { toBech32 } from "@cosmjs/encoding";
import { ManualClock, solve } from "@liro/service-kit";
import { afterEach, describe, expect, it } from "vitest";
import { createSponsorApp } from "../src/app.js";
import { DEFAULT_ALLOWED_MSGS, parseSponsorConfig } from "../src/config.js";
import { OnboardService } from "../src/onboard.js";
import type { AllowanceState, ChainPort, GrantRequest, KeyState, TxPort } from "../src/ports.js";
import { SponsorStore } from "../src/store.js";

const T0 = 1_800_000_000;
const DAY = 86_400;
const addr = (n: number) => toBech32("qor", new Uint8Array(20).fill(n + 1));
const A = addr(0);
const live: (() => void)[] = [];
afterEach(() => {
  for (const f of live.splice(0)) f();
});

class FakeChain implements ChainPort {
  keys = new Map<string, KeyState>();
  allowances = new Map<string, AllowanceState>();
  down = false;
  async keysOf(a: string): Promise<KeyState> {
    if (this.down) throw new Error("rpc down");
    return this.keys.get(a) ?? { pqc: false, kem: false };
  }
  async allowanceOf(a: string): Promise<AllowanceState | null> {
    if (this.down) throw new Error("rpc down");
    return this.allowances.get(a) ?? null;
  }
}

class FakeTx implements TxPort {
  grants: GrantRequest[] = [];
  revokes: string[] = [];
  log: string[] = [];
  failGrant = false;
  failRevoke = false;
  onGrant?: (r: GrantRequest) => void;
  constructor(private readonly chain: FakeChain) {}
  async grant(r: GrantRequest) {
    this.onGrant?.(r);
    if (this.failGrant) throw new Error("tx failed: insufficient fee");
    this.grants.push(r);
    this.log.push(`grant:${r.address}`);
    this.chain.allowances.set(r.address, {
      expiresAt: r.expiresAt,
      remainingUqor: r.spendLimitUqor,
    });
    return { txHash: `G${this.grants.length}` };
  }
  async revoke(a: string) {
    if (this.failRevoke) throw new Error("tx failed");
    this.revokes.push(a);
    this.log.push(`revoke:${a}`);
    this.chain.allowances.delete(a);
    return { txHash: `R${this.revokes.length}` };
  }
}

function mk(env: Record<string, string> = {}) {
  const config = parseSponsorConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: "https://app.example.eu",
    ...env,
  });
  const clock = new ManualClock(T0);
  const chain = new FakeChain();
  const tx = new FakeTx(chain);
  const store = new SponsorStore(":memory:");
  const svc = new OnboardService({ store, chain, tx, clock, config });
  live.push(() => store.close());
  const client = (ip: string) => ({ ip, key: ip, aggregate: ip.split(".").slice(0, 3).join(".") });
  return { config, clock, chain, tx, store, svc, client };
}
const code = async (p: Promise<unknown>) =>
  p.then(
    () => "ok",
    (e: { code?: string }) => e.code,
  );

describe("fee-grant onboarding", () => {
  it("grants a restricted, bounded, short-lived allowance and reports it", async () => {
    const h = mk();
    const s = await h.svc.request(A, h.client("203.0.113.1"), undefined);
    expect(s).toMatchObject({ state: "granted", spendLimitUqor: 100_000, expiresAt: T0 + DAY });
    expect(h.tx.grants[0]).toEqual({
      address: A,
      spendLimitUqor: 100_000,
      expiresAt: T0 + DAY,
      allowedMsgs: DEFAULT_ALLOWED_MSGS,
    });
    expect(h.svc.status(A)).toMatchObject({ state: "granted" });
    expect(h.svc.status(addr(1))).toEqual({ state: "none" });
  });

  it("persists the grant as `granting` BEFORE it sends the transaction", async () => {
    const h = mk();
    let seen: string | undefined;
    h.tx.onGrant = () => {
      seen = h.store.get(A)?.state;
    };
    await h.svc.request(A, h.client("203.0.113.1"), undefined);
    expect(seen).toBe("granting");
  });

  it("uses a plain allowance with the same limit in basic mode, and 110,000 when a window is also paid", async () => {
    const basic = mk({ ONBOARD_ALLOWANCE: "basic" });
    await basic.svc.request(A, basic.client("203.0.113.1"), undefined);
    expect(basic.tx.grants[0]).toMatchObject({ allowedMsgs: [], spendLimitUqor: 100_000 });
    const win = mk({
      ONBOARD_ALLOWED_MSGS: `${DEFAULT_ALLOWED_MSGS.join(",")},/qorechain.pqc.v1.MsgOpenEVMWindow`,
    });
    expect(win.config.onboard.spendLimitUqor).toBe(110_000);
  });

  it("revokes the leftover once both keys are registered, and frees the slot", async () => {
    const h = mk();
    await h.svc.request(A, h.client("203.0.113.1"), undefined);
    expect(await code(h.svc.done(A))).toBe("CONFLICT"); // keys not registered yet: nothing is revoked
    expect(h.tx.revokes).toEqual([]);
    h.chain.keys.set(A, { pqc: true, kem: true });
    expect(await h.svc.done(A)).toMatchObject({ state: "revoked" });
    expect(h.tx.revokes).toEqual([A]);
    expect(await code(h.svc.done(A))).toBe("CONFLICT"); // no active grant any more
  });

  it("marks a grant used when it was spent to nothing and no allowance is left to revoke", async () => {
    const h = mk();
    await h.svc.request(A, h.client("203.0.113.1"), undefined);
    h.chain.keys.set(A, { pqc: true, kem: true });
    h.chain.allowances.delete(A);
    expect(await h.svc.done(A)).toMatchObject({ state: "used" });
    expect(h.tx.revokes).toEqual([]);
  });

  it("refuses an address that already has both keys, and one that is not an address", async () => {
    const h = mk();
    h.chain.keys.set(A, { pqc: true, kem: true });
    expect(await code(h.svc.request(A, h.client("203.0.113.1"), undefined))).toBe("CONFLICT");
    for (const bad of [
      "",
      "cosmos1abc",
      "qor1",
      `qor1${"q".repeat(37)}b`,
      `${A.slice(0, -1)}${A.endsWith("q") ? "p" : "q"}`, // right shape, wrong checksum
      toBech32("cosmos", new Uint8Array(20)), // another prefix
      toBech32("qor", new Uint8Array(32)), // not a 20-byte account
      `${A} `,
      "QOR1" + "q".repeat(38),
    ]) {
      expect(await code(h.svc.request(bad, h.client("203.0.113.1"), undefined)), bad).toBe(
        "BAD_REQUEST",
      );
    }
    expect(h.tx.grants).toHaveLength(0);
  });

  it("replaces an earlier grant for the same address: revoke first, then grant (one allowance per pair)", async () => {
    const h = mk();
    await h.svc.request(A, h.client("203.0.113.1"), undefined);
    h.clock.advance(60);
    await h.svc.request(A, h.client("203.0.113.1"), undefined);
    expect(h.tx.log).toEqual([`grant:${A}`, `revoke:${A}`, `grant:${A}`]);
  });

  it("does not grant when the replacement revoke fails, and does not lose the old row", async () => {
    const h = mk();
    await h.svc.request(A, h.client("203.0.113.1"), undefined);
    h.tx.failRevoke = true;
    expect(await code(h.svc.request(A, h.client("203.0.113.1"), undefined))).toBe("UNAVAILABLE");
    expect(h.tx.grants).toHaveLength(1);
    expect(h.svc.status(A).state).toBe("granted");
  });

  it("reports a failed grant as unavailable, keeps the failure for the status call, and allows a retry", async () => {
    const h = mk();
    h.tx.failGrant = true;
    expect(await code(h.svc.request(A, h.client("203.0.113.1"), undefined))).toBe("UNAVAILABLE");
    expect(h.svc.status(A).state).toBe("failed");
    h.tx.failGrant = false;
    expect(await h.svc.request(A, h.client("203.0.113.1"), undefined)).toMatchObject({
      state: "granted",
    });
  });

  it("treats an unreadable chain as unavailable and grants nothing", async () => {
    const h = mk();
    h.chain.down = true;
    expect(await code(h.svc.request(A, h.client("203.0.113.1"), undefined))).toBe("UNAVAILABLE");
    expect(h.tx.grants).toHaveLength(0);
  });
});

describe("limits", () => {
  it("limits per client per day, per /24 aggregate, per address, and in total", async () => {
    const h = mk({
      ONBOARD_PER_CLIENT_PER_DAY: "2",
      AGGREGATE_MULTIPLIER: "2",
      ONBOARD_PER_ADDRESS_PER_DAY: "2",
      ONBOARD_MAX_PER_DAY: "6",
    });
    const ask = (n: number, ip: string) => h.svc.request(addr(n), h.client(ip), undefined);
    await ask(0, "203.0.113.1");
    await ask(1, "203.0.113.1");
    expect(await code(ask(2, "203.0.113.1"))).toBe("QUOTA_EXCEEDED"); // client limit
    await ask(2, "203.0.113.2");
    await ask(3, "203.0.113.2"); // 4 from the /24 = the aggregate (2 x 2)
    expect(await code(ask(4, "203.0.113.3"))).toBe("QUOTA_EXCEEDED"); // aggregate limit
    await ask(4, "198.18.0.1");
    await ask(5, "198.18.0.1");
    expect(await code(ask(6, "192.0.2.1"))).toBe("QUOTA_EXCEEDED"); // 6 in total today
    h.clock.advance(DAY + 1);
    expect(await ask(6, "192.0.2.1")).toMatchObject({ state: "granted" });
  });

  it("limits repeats for one address, whoever asks", async () => {
    const h = mk({ ONBOARD_PER_ADDRESS_PER_DAY: "2", ONBOARD_PER_CLIENT_PER_DAY: "100" });
    await h.svc.request(A, h.client("203.0.113.1"), undefined);
    await h.svc.request(A, h.client("198.18.0.1"), undefined);
    expect(await code(h.svc.request(A, h.client("192.0.2.1"), undefined))).toBe("QUOTA_EXCEEDED");
  });

  it("stops at the daily spend budget", async () => {
    const h = mk({ MAX_SPEND_PER_DAY_UQOR: "250000", ONBOARD_PER_CLIENT_PER_DAY: "100" }); // two onboardings of about 108,000
    await h.svc.request(addr(0), h.client("203.0.113.1"), undefined);
    await h.svc.request(addr(1), h.client("203.0.113.1"), undefined);
    const e = (await h.svc
      .request(addr(2), h.client("203.0.113.1"), undefined)
      .catch((x) => x)) as { code: string; message: string };
    expect(e.code).toBe("QUOTA_EXCEEDED");
    expect(e.message).toContain("budget");
  });

  it("asks for proof of work when it is on, spends it only on success, and refuses a replay", async () => {
    const h = mk({ POW_BITS: "6", ONBOARD_PER_CLIENT_PER_DAY: "1" });
    expect(await code(h.svc.request(A, h.client("203.0.113.1"), undefined))).toBe("POW_REQUIRED");
    const c1 = h.svc.issuePow();
    const sol1 = { challenge: c1.challenge, x: solve(c1.challenge, c1.difficulty) };
    expect(await h.svc.request(A, h.client("203.0.113.1"), sol1)).toMatchObject({
      state: "granted",
    });
    expect(await code(h.svc.request(addr(1), h.client("198.18.0.1"), sol1))).toBe("POW_REQUIRED"); // replay
    const c2 = h.svc.issuePow();
    const sol2 = { challenge: c2.challenge, x: solve(c2.challenge, c2.difficulty) };
    expect(await code(h.svc.request(addr(1), h.client("203.0.113.1"), sol2))).toBe(
      "QUOTA_EXCEEDED",
    ); // refused by quota...
    expect(await h.svc.request(addr(1), h.client("198.18.0.1"), sol2)).toMatchObject({
      state: "granted",
    }); // ...so the work still counts
  });

  it("serialises parallel requests: ten at once cannot beat a limit of two", async () => {
    const h = mk({ ONBOARD_MAX_PER_DAY: "2", ONBOARD_PER_CLIENT_PER_DAY: "100" });
    const r = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        code(h.svc.request(addr(i), h.client("203.0.113.1"), undefined)),
      ),
    );
    expect(r.filter((x) => x === "ok")).toHaveLength(2);
    expect(h.tx.grants).toHaveLength(2);
  });
});

describe("sweeper", () => {
  it("revokes lapsed grants and grants whose keys are done (the client forgot to say so)", async () => {
    const h = mk();
    await h.svc.request(addr(0), h.client("203.0.113.1"), undefined);
    await h.svc.request(addr(1), h.client("203.0.113.2"), undefined);
    h.chain.keys.set(addr(1), { pqc: true, kem: true });
    expect((await h.svc.sweep()).revoked).toBe(1); // addr(1): done
    expect(h.svc.status(addr(1)).state).toBe("revoked");
    expect(h.svc.status(addr(0)).state).toBe("granted"); // still within its 24 hours
    h.clock.advance(DAY + 1);
    expect((await h.svc.sweep()).revoked).toBe(1);
    expect(h.svc.status(addr(0)).state).toBe("expired");
    expect(h.tx.revokes.sort()).toEqual([addr(0), addr(1)].sort());
  });

  it("reconciles a grant left `granting` by a crash from what the chain says", async () => {
    const h = mk();
    const base = {
      createdAt: T0,
      expiresAt: T0 + DAY,
      spendLimitUqor: 100_000,
      txHash: null,
      error: null,
      state: "granting" as const,
    };
    h.store.put({ ...base, address: addr(0) });
    h.store.put({ ...base, address: addr(1) });
    h.chain.allowances.set(addr(0), { expiresAt: T0 + DAY, remainingUqor: 100_000 }); // the tx did go through
    await h.svc.sweep();
    expect(h.svc.status(addr(0)).state).toBe("granted");
    expect(h.svc.status(addr(1)).state).toBe("failed");
  });

  it("leaves a grant for the next pass when the revoke fails", async () => {
    const h = mk();
    await h.svc.request(A, h.client("203.0.113.1"), undefined);
    h.clock.advance(DAY + 1);
    h.tx.failRevoke = true;
    expect((await h.svc.sweep()).revoked).toBe(0);
    expect(h.svc.status(A).state).toBe("granted");
    h.tx.failRevoke = false;
    expect((await h.svc.sweep()).revoked).toBe(1);
  });
});

describe("configuration", () => {
  const dev = { LIRO_PROFILE: "dev", ALLOWED_ORIGINS: "https://app.example.eu" };
  it("keeps the allowed messages and the limit consistent", () => {
    expect(parseSponsorConfig(dev).onboard.allowedMsgs).toEqual(DEFAULT_ALLOWED_MSGS);
    const withWindow = `${DEFAULT_ALLOWED_MSGS.join(",")},/qorechain.pqc.v1.MsgOpenEVMWindow`;
    expect(() =>
      parseSponsorConfig({
        ...dev,
        ONBOARD_ALLOWED_MSGS: withWindow,
        ONBOARD_SPEND_LIMIT_UQOR: "105000",
      }),
    ).toThrow(/110,000/);
    expect(
      parseSponsorConfig({
        ...dev,
        ONBOARD_ALLOWED_MSGS: withWindow,
        ONBOARD_SPEND_LIMIT_UQOR: "110000",
      }).onboard.spendLimitUqor,
    ).toBe(110_000);
    expect(() => parseSponsorConfig({ ...dev, ONBOARD_SPEND_LIMIT_UQOR: "50000" })).toThrow(
      /100,000/,
    );
    expect(() => parseSponsorConfig({ ...dev, ONBOARD_ALLOWED_MSGS: "not a url" })).toThrow(
      /type URL/,
    );
    expect(() => parseSponsorConfig({ ...dev, ONBOARD_ALLOWANCE: "open" })).toThrow(
      /ONBOARD_ALLOWANCE/,
    );
  });

  it("requires a daily spend cap and https in production", () => {
    const prod = { LIRO_PROFILE: "production", ALLOWED_ORIGINS: "https://app.example.eu" };
    expect(() => parseSponsorConfig(prod)).toThrow(/MAX_SPEND_PER_DAY_UQOR/);
    expect(
      parseSponsorConfig({ ...prod, MAX_SPEND_PER_DAY_UQOR: "30000000" }).onboard.powBits,
    ).toBe(16);
    expect(() =>
      parseSponsorConfig({ ...prod, MAX_SPEND_PER_DAY_UQOR: "1", ALLOWED_ORIGINS: "http://a.eu" }),
    ).toThrow(/https/);
  });
});

describe("HTTP", () => {
  function web(env: Record<string, string> = {}) {
    const h = mk(env);
    const app = createSponsorApp({
      onboard: h.svc,
      config: h.config,
      granterAddress: addr(9),
      peerAddress: (c) => c.req.header("x-test-peer") ?? "198.51.100.1",
    });
    const call = async (
      method: string,
      path: string,
      body?: unknown,
      headers: Record<string, string> = {},
    ) => {
      const res = await app.fetch(
        new Request(`http://sp.test${path}`, {
          method,
          headers: {
            ...(body !== undefined ? { "content-type": "application/json" } : {}),
            ...headers,
          },
          body: body === undefined ? undefined : JSON.stringify(body),
        }),
      );
      const t = await res.text();
      return { status: res.status, json: t ? (JSON.parse(t) as any) : null };
    };
    return { ...h, call };
  }

  it("serves its config, onboards, reports status and finishes", async () => {
    const h = web();
    const cfg = await h.call("GET", "/v1/config");
    expect(cfg.json).toMatchObject({
      granter: addr(9),
      allowance: "restricted",
      spendLimitUqor: 100_000,
      powRequired: false,
    });
    expect(cfg.json.allowedMsgs).toEqual(DEFAULT_ALLOWED_MSGS);
    const r = await h.call("POST", "/v1/onboard", { address: A });
    expect(r.status).toBe(202);
    expect(r.json.state).toBe("granted");
    expect((await h.call("GET", `/v1/onboard/${A}`)).json.state).toBe("granted");
    h.chain.keys.set(A, { pqc: true, kem: true });
    expect((await h.call("POST", `/v1/onboard/${A}/done`)).json.state).toBe("revoked");
  });

  it("rejects bad bodies, unknown fields and the wrong content type", async () => {
    const h = web();
    expect((await h.call("POST", "/v1/onboard", { address: A, note: "hi" })).status).toBe(400);
    expect((await h.call("POST", "/v1/onboard", { address: 5 })).status).toBe(400);
    expect(
      (await h.call("POST", "/v1/onboard", { address: A, pow: { challenge: 1, x: 2 } })).status,
    ).toBe(400);
    expect((await h.call("POST", "/v1/onboard", [])).status).toBe(400);
    expect(
      (await h.call("POST", "/v1/onboard", { address: A }, { "content-type": "text/plain" }))
        .status,
    ).toBe(415);
    expect((await h.call("GET", "/v1/onboard/not-an-address")).status).toBe(400);
    expect(h.tx.grants).toHaveLength(0);
  });
});
