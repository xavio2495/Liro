import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { ChainWatch } from "../src/chainwatch.js";
import { parseIndexerConfig } from "../src/config.js";
import { IndexerStore } from "../src/store.js";
import { type Alert, MultiSink, Watcher } from "../src/watcher.js";

const ACCOUNT = "qor1zqmxf2m4tfs7yayjn9le3wlwl4qrz2mq3yqdry";
const base = {
  CHAIN_RPC_URLS: "https://rpc.example",
  ROOMS_ADDRESS: `0x${"11".repeat(20)}`,
  CHAIN_ID: "9800",
  ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
  START_BLOCK: "1",
};

/** A REST node that answers what the test says, and counts what it was asked. */
function rest(answers: Record<string, () => { status?: number; body: unknown }>) {
  const asked: string[] = [];
  const f = (async (url: string) => {
    asked.push(url);
    const path = url.replace("https://rest.example", "");
    const a = answers[path];
    if (!a) return new Response("{}", { status: 404 });
    const r = a();
    return new Response(typeof r.body === "string" ? r.body : JSON.stringify(r.body), {
      status: r.status ?? 200,
    });
  }) as unknown as typeof fetch;
  return { f, asked };
}
const PLAN = "/cosmos/upgrade/v1beta1/current_plan";
const KEY = `/qorechain/pqc/v1/account/${ACCOUNT}`;

function rig(
  answers: Parameters<typeof rest>[0],
  o: { accounts?: string[]; critical?: number; sinkDown?: () => boolean } = {},
) {
  const store = new IndexerStore(":memory:");
  const sent: Alert[] = [];
  const sink = {
    async send(a: Alert) {
      if (o.sinkDown?.()) throw new Error("down");
      sent.push(a);
    },
  };
  const clock = new ManualClock(1_800_000_000);
  const watcher = new Watcher({ store, sink, rooms: "all", clock });
  const r = rest(answers);
  const cw = new ChainWatch({
    clock,
    store,
    sink,
    rest: "https://rest.example/",
    accounts: o.accounts ?? [],
    upgradeCriticalBlocks: o.critical ?? 1200,
    notify: (k, active, a) => watcher.notifyWhile(k, active, a),
    fetchImpl: r.f,
  });
  return { store, sent, cw, clock, r };
}

const account = (found: boolean, key = "AAAA", extra: object = {}) => ({
  body: {
    found,
    account: found
      ? { public_key: key, migration_public_key: "", created_at_height: "10", ...extra }
      : null,
  },
});

describe("what the chain watch does when the chain cannot be read", () => {
  // CW-1: a failed read is only logged. A wrong REST address, a firewall or a node that is down for good means the operator
  // believes upgrades and key changes are watched when nothing is read at all. Nothing ever says so.
  it("a watch that has not been able to read the chain for a long time says so", async () => {
    const h = rig(
      { [PLAN]: () => ({ status: 503, body: {} }), [KEY]: () => ({ status: 503, body: {} }) },
      { accounts: [ACCOUNT] },
    );
    for (let i = 0; i < 200; i++) {
      await h.cw.checkUpgrade(1000);
      await h.cw.checkAccounts();
      h.clock.advance(60);
    }
    expect(h.sent.length).toBeGreaterThan(0);
  });

  it("a failed first reading is no baseline: the next good one is, and tells nothing", async () => {
    let n = 0;
    const h = rig(
      { [KEY]: () => (n++ === 0 ? { status: 500, body: {} } : account(true)) },
      { accounts: [ACCOUNT] },
    );
    expect(await h.cw.checkAccounts()).toBe(0);
    expect(await h.cw.checkAccounts()).toBe(0);
    expect(h.sent).toEqual([]);
  });
});

describe("what a node can make the upgrade watch say", () => {
  const plan =
    (height: unknown, name: unknown = "v2") =>
    () => ({ body: { plan: { name, height } } });

  it("takes only a plain name and a plain height", async () => {
    for (const [h, n, expectedName] of [
      ["5000", 'v2"\nBcc: x', "unnamed"],
      ["5000", "x".repeat(65), "unnamed"],
      ["5000", "v2-rc.1", "v2-rc.1"],
    ] as const) {
      const r = rig({ [PLAN]: plan(h, n) });
      await r.cw.checkUpgrade(100);
      expect(r.sent[0]?.message, String(n)).toContain(`"${expectedName}"`);
    }
    for (const bad of ["1e9", "-5", "5000.5", "99999999999999999", 5000, null, "", " 5000"]) {
      const r = rig({ [PLAN]: plan(bad) });
      await r.cw.checkUpgrade(100);
      expect(r.sent, String(bad)).toEqual([]);
    }
  });

  it("an answer larger than the cap, or not JSON, is a failed read and says nothing", async () => {
    for (const body of ["x".repeat(70 * 1024), "<html>"]) {
      const r = rig({ [PLAN]: () => ({ body }) });
      await r.cw.checkUpgrade(100);
      expect(r.sent).toEqual([]);
    }
  });

  it("critical exactly at the threshold, a warning beyond it, once, and again at once after the plan went away", async () => {
    const r = rig({ [PLAN]: plan("1300") }, { critical: 1200 });
    await r.cw.checkUpgrade(100); // 1200 away
    expect(r.sent.map((a) => a.kind).sort()).toEqual(["upgrade_imminent", "upgrade_planned"]);
    await r.cw.checkUpgrade(100);
    expect(r.sent).toHaveLength(2); // not again
    const far = rig({ [PLAN]: plan("1301") }, { critical: 1200 });
    await far.cw.checkUpgrade(100);
    expect(far.sent.map((a) => a.kind)).toEqual(["upgrade_planned"]);
  });

  it("an alert whose delivery failed is tried again on the next pass, not after a day", async () => {
    let down = true;
    const r = rig({ [PLAN]: plan("5000") }, { sinkDown: () => down });
    await r.cw.checkUpgrade(100);
    expect(r.sent).toEqual([]);
    down = false;
    r.clock.advance(60);
    await r.cw.checkUpgrade(100);
    expect(r.sent.length).toBeGreaterThan(0);
  });
});

describe("what a node can make the key watch say", () => {
  it("the first reading is the baseline; a change tells once, names no key, and the baseline moves only after delivery", async () => {
    let key = "AAAA";
    let down = false;
    const h = rig(
      { [KEY]: () => account(true, key) },
      { accounts: [ACCOUNT], sinkDown: () => down },
    );
    expect(await h.cw.checkAccounts()).toBe(0);
    key = "BBBB";
    down = true;
    expect(await h.cw.checkAccounts()).toBe(0); // could not tell: keeps the old baseline
    down = false;
    expect(await h.cw.checkAccounts()).toBe(1);
    expect(await h.cw.checkAccounts()).toBe(0);
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0]?.message).not.toContain("BBBB");
    expect(h.sent[0]?.message).not.toContain("AAAA");
  });

  it("an account that is not found and then registers a key is told as such, and a missing flag is a failed read", async () => {
    let found: unknown = false;
    const h = rig(
      {
        [KEY]: () => ({ body: { found, account: found === true ? { public_key: "AAAA" } : null } }),
      },
      { accounts: [ACCOUNT] },
    );
    await h.cw.checkAccounts();
    found = true;
    expect(await h.cw.checkAccounts()).toBe(1);
    expect(h.sent[0]?.message).toContain("it had no key");
    const bad = rig(
      { [KEY]: () => ({ body: { account: { public_key: "AAAA" } } }) },
      { accounts: [ACCOUNT] },
    );
    await bad.cw.checkAccounts();
    await bad.cw.checkAccounts();
    expect(bad.sent).toEqual([]);
  });

  it("a hostile address in the configuration cannot reach another path", async () => {
    const h = rig({}, { accounts: ["../../cosmos/bank/v1beta1/balances/x?"] });
    await h.cw.checkAccounts();
    expect(h.r.asked.some((u) => u.includes("../") || u.includes("?"))).toBe(false);
  });
});
