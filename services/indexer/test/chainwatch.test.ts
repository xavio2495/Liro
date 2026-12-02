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

describe("a planned chain upgrade", () => {
  it("is told once as a warning, as critical when it is near, and not again while it stays true", async () => {
    let height = "5000";
    const h = rig({ [PLAN]: () => ({ body: { plan: { name: "v2-upgrade", height } } }) });
    await h.cw.checkUpgrade(1000);
    expect(h.sent.map((a) => [a.kind, a.severity])).toEqual([["upgrade_planned", "warning"]]);
    expect(h.sent[0]?.message).toContain('"v2-upgrade"');
    expect(h.sent[0]?.message).toContain("4000 blocks away");
    await h.cw.checkUpgrade(1500);
    expect(h.sent).toHaveLength(1);
    await h.cw.checkUpgrade(4000); // 1000 blocks away: critical
    expect(h.sent.map((a) => a.kind)).toEqual(["upgrade_planned", "upgrade_imminent"]);
    expect(h.sent[1]?.severity).toBe("critical");
    await h.cw.checkUpgrade(4001);
    expect(h.sent).toHaveLength(2);
    // a day later, if it is still planned, it is told again
    h.clock.advance(86_401);
    await h.cw.checkUpgrade(4002);
    expect(h.sent.length).toBeGreaterThan(2);
    void height;
  });

  it("forgets what it said when the plan goes away, and says a new plan at once", async () => {
    let plan: unknown = { name: "a", height: "5000" };
    const h = rig({ [PLAN]: () => ({ body: { plan } }) });
    await h.cw.checkUpgrade(100);
    plan = null;
    await h.cw.checkUpgrade(200);
    plan = { name: "a", height: "5000" };
    await h.cw.checkUpgrade(300);
    expect(h.sent.filter((a) => a.kind === "upgrade_planned")).toHaveLength(2);
  });

  it("says nothing when there is no plan, and a failed read is not an alert", async () => {
    const none = rig({ [PLAN]: () => ({ body: '{"plan":null}' }) }); // diana's answer when nothing is planned
    await none.cw.checkUpgrade(1);
    expect(none.sent).toEqual([]);
    const down = rig({ [PLAN]: () => ({ status: 503, body: "" }) });
    await down.cw.checkUpgrade(1);
    expect(down.sent).toEqual([]);
    const junk = rig({ [PLAN]: () => ({ body: "<html>" }) });
    await junk.cw.checkUpgrade(1);
    expect(junk.sent).toEqual([]);
  });

  it("keeps a plan name that is not plain text out of the alert", async () => {
    const h = rig({ [PLAN]: () => ({ body: { plan: { name: "x\nBcc: a@b.c", height: "9" } } }) });
    await h.cw.checkUpgrade(1);
    expect(h.sent[0]?.message).toContain('"unnamed"');
    expect(h.sent[0]?.message).not.toContain("Bcc");
  });

  it("tries again when the sink is down", async () => {
    let down = true;
    const h = rig(
      { [PLAN]: () => ({ body: { plan: { name: "a", height: "9000" } } }) },
      { sinkDown: () => down },
    );
    await h.cw.checkUpgrade(100);
    expect(h.sent).toEqual([]);
    down = false;
    await h.cw.checkUpgrade(101);
    expect(h.sent).toHaveLength(1);
  });
});

describe("a registered key that changed", () => {
  /** diana's answer for an account with a key (read-only check, 2026-12-02); the key itself is shortened here. */
  const record = (
    o: {
      public_key?: string;
      migration_public_key?: string | null;
      created_at_height?: string;
    } = {},
  ) => ({
    found: true,
    account: {
      address: ACCOUNT,
      public_key: o.public_key ?? "AAAA",
      algorithm_id: 1,
      algorithm_name: "dilithium5",
      ecdsa_pubkey: "A2d0Y29tcHJlc3NlZA==",
      key_type: "hybrid",
      created_at_height: o.created_at_height ?? "11102407",
      migration_public_key: o.migration_public_key ?? null,
      migration_algorithm_id: 0,
      classical_key_source: "stored",
      possession_proven: true,
    },
  });
  const answer =
    (o: Parameters<typeof record>[0] = {}) =>
    () => ({ body: record(o) });

  it("takes the first reading as the baseline, and tells a change once, naming what changed", async () => {
    let a = answer();
    const h = rig({ [KEY]: () => a() }, { accounts: [ACCOUNT] });
    expect(await h.cw.checkAccounts()).toBe(0); // baseline
    expect(await h.cw.checkAccounts()).toBe(0);
    a = answer({ public_key: "BBBB", created_at_height: "11112971" });
    expect(await h.cw.checkAccounts()).toBe(1);
    expect(h.sent[0]).toMatchObject({ kind: "pqc_key_changed", severity: "critical" });
    expect(h.sent[0]?.message).toContain(ACCOUNT);
    expect(h.sent[0]?.message).toContain("the key, the registration height");
    expect(await h.cw.checkAccounts()).toBe(0); // not again
    // no key is ever in the alert
    expect(JSON.stringify(h.sent)).not.toContain("BBBB");
  });

  it("notices a migration key appearing, even when the key itself is the same", async () => {
    let a = answer();
    const h = rig({ [KEY]: () => a() }, { accounts: [ACCOUNT] });
    await h.cw.checkAccounts();
    a = answer({ migration_public_key: "CCCC" });
    expect(await h.cw.checkAccounts()).toBe(1);
    expect(h.sent[0]?.message).toContain("the migration key");
    expect(h.sent[0]?.message).not.toContain("CCCC");
  });

  it("tells an account that had no key and now has one, and one that lost it (found: false is explicit)", async () => {
    let a: () => { body: unknown } = () => ({ body: { found: false } });
    const h = rig({ [KEY]: () => a() }, { accounts: [ACCOUNT] });
    await h.cw.checkAccounts();
    a = answer();
    expect(await h.cw.checkAccounts()).toBe(1);
    expect(h.sent[0]?.message).toContain("it had no key");
    a = () => ({ body: { found: false } });
    expect(await h.cw.checkAccounts()).toBe(1);
    expect(h.sent[1]?.message).toContain("it has no key now");
  });

  it("is not an alert when the node cannot be read or answers something else, and keeps the baseline when the sink is down", async () => {
    let status = 200;
    let pk = "AAAA";
    let down = false;
    const h = rig(
      { [KEY]: () => ({ status, body: record({ public_key: pk }) }) },
      { accounts: [ACCOUNT], sinkDown: () => down },
    );
    await h.cw.checkAccounts();
    status = 500;
    expect(await h.cw.checkAccounts()).toBe(0);
    status = 200;
    pk = "BBBB";
    down = true;
    expect(await h.cw.checkAccounts()).toBe(0);
    down = false;
    expect(await h.cw.checkAccounts()).toBe(1); // the change is told once the sink is back
    // an answer without the found flag (another endpoint, an error body) changes nothing
    const odd = rig(
      { [KEY]: () => ({ body: { code: 12, message: "Not Implemented" } }) },
      { accounts: [ACCOUNT] },
    );
    expect(await odd.cw.checkAccounts()).toBe(0);
    expect(odd.store.getMeta(`pqc:${ACCOUNT}`)).toBeUndefined();
  });
});

describe("where alerts go", () => {
  const alert: Alert = { kind: "paused", severity: "critical", message: "m" };
  it("counts an alert as delivered when one sink took it, and fails when none did", async () => {
    const got: Alert[] = [];
    const good = { send: async (a: Alert) => void got.push(a) };
    const bad = {
      send: async () => {
        throw new Error("x");
      },
    };
    await new MultiSink([bad, good]).send(alert);
    expect(got).toHaveLength(1);
    await expect(new MultiSink([bad, bad]).send(alert)).rejects.toThrow();
    expect(() => new MultiSink([])).toThrow();
  });

  it("is configured with a relay URL and its secret, and the accounts need a REST endpoint", () => {
    const relay = {
      WATCH_RELAY_URL: "https://relay.example/v1/internal/alerts",
      WATCH_RELAY_SECRET: "r".repeat(40),
    };
    expect(parseIndexerConfig({ ...base, ...relay }).watch).toMatchObject({
      webhookUrl: null,
      relay: { url: relay.WATCH_RELAY_URL },
    });
    expect(() => parseIndexerConfig({ ...base, WATCH_RELAY_URL: relay.WATCH_RELAY_URL })).toThrow(
      /WATCH_RELAY_SECRET/,
    );
    expect(() => parseIndexerConfig({ ...base, ...relay, WATCH_ACCOUNTS: ACCOUNT })).toThrow(
      /QORE_REST/,
    );
    expect(() =>
      parseIndexerConfig({
        ...base,
        ...relay,
        WATCH_ACCOUNTS: "bob",
        QORE_REST: "https://rest.example",
      }),
    ).toThrow(/qor1/);
    expect(
      parseIndexerConfig({
        ...base,
        ...relay,
        WATCH_ACCOUNTS: ACCOUNT,
        QORE_REST: "https://rest.example",
      }).watch,
    ).toMatchObject({ accounts: [ACCOUNT], rest: "https://rest.example" });
    expect(() =>
      parseIndexerConfig({
        ...base,
        WATCH_RELAY_URL: "http://relay.example/x",
        WATCH_RELAY_SECRET: "r".repeat(40),
      }),
    ).toThrow(/https/);
  });
});

describe("a watch that cannot read the chain says so", () => {
  it("tells once after a long run of failed reads, and again only after the renotify period, and clears when a read works", async () => {
    let up = false;
    const h = rig({
      [PLAN]: () => (up ? { body: { plan: null } } : { status: 503, body: {} }),
    });
    for (let i = 0; i < 20; i++) {
      await h.cw.checkUpgrade(1);
      h.clock.advance(60);
    }
    expect(h.sent.filter((a) => a.kind === "chain_watch_blind")).toHaveLength(0); // 20 minutes: not yet
    for (let i = 0; i < 20; i++) {
      await h.cw.checkUpgrade(1);
      h.clock.advance(60);
    }
    expect(h.sent.filter((a) => a.kind === "chain_watch_blind")).toHaveLength(1);
    expect(h.sent.at(-1)?.severity).toBe("warning");
    up = true;
    await h.cw.checkUpgrade(1);
    up = false;
    for (let i = 0; i < 40; i++) {
      await h.cw.checkUpgrade(1);
      h.clock.advance(60);
    }
    // the first good read cleared it, so the next run of failures is told again
    expect(h.sent.filter((a) => a.kind === "chain_watch_blind")).toHaveLength(2);
  });
});
