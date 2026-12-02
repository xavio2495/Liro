import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ManualClock } from "@liro/service-kit";
import type { Hex } from "viem";
import { describe, expect, it } from "vitest";
import { type ChainLog, Ingestor } from "../src/ingest.js";
import { topicOf } from "../src/logfold.js";
import { IndexerStore } from "../src/store.js";
import { type Alert, type AlertSink, Watcher, WebhookSink } from "../src/watcher.js";

interface FixtureEvent {
  name: string;
  roomId: Hex;
  topics: Hex[];
  data: Hex;
}
const fixture = JSON.parse(
  readFileSync(
    join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "..",
      "packages",
      "abi",
      "test",
      "fixtures",
      "v2-events.json",
    ),
    "utf8",
  ),
) as { events: FixtureEvent[] };
const bare = (h: string) => h.toLowerCase().replace(/^0x/, "");
const logs: ChainLog[] = fixture.events.map((e, i) => ({
  block: 100 + Math.floor(i / 3),
  blockHash: `0x${"b".repeat(64)}`,
  logIndex: i % 3,
  txHash: `0x${(i + 1).toString(16).padStart(64, "0")}`,
  topics: e.topics,
  data: e.data,
}));
const ingest = async (store: IndexerStore, upTo: number) => {
  const part = logs.slice(0, upTo);
  await new Ingestor({
    store,
    startBlock: 100,
    source: {
      latestBlock: async () => 100 + Math.ceil(upTo / 3),
      blockHash: async () => `0x${"b".repeat(64)}`,
      getLogs: async (a, b) => part.filter((l) => l.block >= a && l.block <= b),
    },
  }).step();
};
class Sink implements AlertSink {
  sent: Alert[] = [];
  failing = false;
  async send(a: Alert) {
    if (this.failing) throw new Error("down");
    this.sent.push(a);
  }
}
const ALERTING = new Set([
  "RolesChanged",
  "RoleChangeProposed",
  "RoleChangeCancelled",
  "CompromiseProposed",
  "AccountCompromised",
  "AdminProposed",
  "AdminChangeCancelled",
  "AdminAccepted",
  "MigrationProposed",
  "MigrationExecuted",
  "MigrationCancelled",
  "Paused",
  "Unpaused",
  "DocumentRetired",
  "LeavesRevoked",
]);

describe("Watcher: events", () => {
  it("does not flood on its first run, then alerts once for each new event an operator cares about", async () => {
    const store = new IndexerStore(":memory:");
    const sink = new Sink();
    const w = new Watcher({ store, sink, rooms: "all", maxPerRoomPerHour: 1000 });
    await ingest(store, 15);
    expect(await w.scan()).toEqual({ sent: 0 }); // primed at what exists
    await ingest(store, logs.length);
    const r = await w.scan();
    const expected = fixture.events.slice(15).filter((e) => ALERTING.has(e.name)).length;
    expect(expected).toBeGreaterThan(0);
    expect(r.sent).toBe(expected);
    expect(sink.sent).toHaveLength(expected);
    expect((await w.scan()).sent).toBe(0); // each exactly once
  });

  it("describes events with public data only, and labels the serious ones critical", async () => {
    const store = new IndexerStore(":memory:");
    const sink = new Sink();
    const w = new Watcher({ store, sink, rooms: "all" });
    await ingest(store, 0);
    await w.scan();
    await ingest(store, logs.length);
    await w.scan();
    const kinds = new Set(sink.sent.map((a) => a.kind));
    for (const a of sink.sent) {
      expect(a.message).toMatch(/^Room [0-9a-f]{10}…: /);
      expect(a.message).not.toMatch(/0x[0-9a-f]{64}/); // never a full id or hash
    }
    if (fixture.events.some((e) => e.name === "RolesChanged")) {
      expect(kinds.has("roles_changed")).toBe(true);
      expect(sink.sent.find((a) => a.kind === "roles_changed")?.message).toMatch(
        /account 0x[0-9a-f]{40}, mask \d+/,
      );
    }
    expect(
      sink.sent.filter((a) => a.kind === "paused").every((a) => a.severity === "critical"),
    ).toBe(true);
  });

  it("only watches the rooms it was given", async () => {
    const store = new IndexerStore(":memory:");
    await ingest(store, 0);
    const probe = new Sink();
    const w0 = new Watcher({ store, sink: probe, rooms: "all" });
    await w0.scan();
    await ingest(store, logs.length);
    await w0.scan();
    const room = probe.sent.find((a) => a.roomId)?.roomId as string;
    expect(room).toBeTruthy();

    const store2 = new IndexerStore(":memory:");
    await ingest(store2, 0);
    const sink = new Sink();
    const w = new Watcher({ store: store2, sink, rooms: new Set([room]) });
    await w.scan();
    await ingest(store2, logs.length);
    await w.scan();
    expect(sink.sent.length).toBeGreaterThan(0);
    expect(sink.sent.every((a) => a.roomId === room)).toBe(true);
    expect(sink.sent.length).toBeLessThan(probe.sent.length);
  });

  it("a sink that is down gets the same alerts again; nothing is lost or repeated", async () => {
    const store = new IndexerStore(":memory:");
    const sink = new Sink();
    const w = new Watcher({ store, sink, rooms: "all" });
    await ingest(store, 0);
    await w.scan();
    await ingest(store, logs.length);
    sink.failing = true;
    expect((await w.scan()).sent).toBe(0);
    sink.failing = false;
    const first = await w.scan();
    expect(first.sent).toBeGreaterThan(0);
    expect(new Set(sink.sent.map((a) => `${a.roomId}:${a.seq}`)).size).toBe(sink.sent.length);
    expect((await w.scan()).sent).toBe(0);
  });
});

describe("Watcher: the indexer itself and the contract", () => {
  const status = (over = {}) => ({
    cursor: 100,
    latest: 100,
    lagBlocks: 0,
    suspectRooms: [] as string[],
    lastError: null as string | null,
    verifyErrors: 0,
    getLogsErrors: 0,
    ...over,
  });

  it("alerts on lag, a stopped ingestion and suspect rooms, and repeats only after the renotify period", async () => {
    const store = new IndexerStore(":memory:");
    const sink = new Sink();
    const clock = new ManualClock(1_800_000_000);
    const w = new Watcher({
      store,
      sink,
      rooms: "all",
      clock,
      maxLagBlocks: 10,
      renotifySeconds: 3600,
    });
    expect(await w.checkHealth(status())).toBe(0);
    const bad = status({ lagBlocks: 50, lastError: "boom", suspectRooms: ["a".repeat(64)] });
    expect(await w.checkHealth(bad)).toBe(3);
    expect(await w.checkHealth(bad)).toBe(0); // still true, not yet time
    clock.advance(3601);
    expect(await w.checkHealth(bad)).toBe(3);
    expect(sink.sent.map((a) => a.kind).sort()).toEqual([
      "indexer_lagging",
      "indexer_lagging",
      "indexer_stopped",
      "indexer_stopped",
      "rooms_suspect",
      "rooms_suspect",
    ]);
    // it recovers, and the next failure is told at once
    await w.checkHealth(status());
    expect(await w.checkHealth(status({ lastError: "again" }))).toBe(1);
  });

  it("alerts when the contract or chain stops being the pinned one", async () => {
    const store = new IndexerStore(":memory:");
    const sink = new Sink();
    const w = new Watcher({ store, sink, rooms: "all" });
    expect(await w.checkIdentity(async () => {})).toBe(true);
    expect(sink.sent).toHaveLength(0);
    expect(
      await w.checkIdentity(async () => {
        throw new Error("chain: the code is not one of the pinned deployments");
      }),
    ).toBe(false);
    expect(sink.sent[0]).toMatchObject({ kind: "contract_identity", severity: "critical" });
    await w.checkIdentity(async () => {
      throw new Error("still");
    });
    expect(sink.sent).toHaveLength(1); // not again within the period
  });
});

describe("WebhookSink", () => {
  it("posts Slack-compatible JSON to an https URL and fails loudly otherwise", async () => {
    const calls: { url: string; body: Record<string, unknown> }[] = [];
    const ok = (async (url: string, init: RequestInit) => {
      calls.push({ url, body: JSON.parse(init.body as string) });
      return new Response(null, { status: 200 });
    }) as unknown as typeof fetch;
    const sink = new WebhookSink("https://hooks.example.eu/x", ok);
    await sink.send({
      kind: "paused",
      severity: "critical",
      message: "Room abcd1234…: the room was paused.",
    });
    expect(calls[0]?.body.text).toBe("[liro critical] Room abcd1234…: the room was paused.");
    expect(calls[0]?.body.kind).toBe("paused");
    const bad = new WebhookSink(
      "https://hooks.example.eu/x",
      (async () => new Response(null, { status: 500 })) as unknown as typeof fetch,
    );
    await expect(bad.send({ kind: "k", severity: "info", message: "m" })).rejects.toThrow(/500/);
    expect(() => new WebhookSink("http://hooks.example.eu/x")).toThrow(/https/);
    expect(() => new WebhookSink("https://u:p@hooks.example.eu/x")).toThrow(/credentials/);
  });
});

describe("Watcher: details and flood control", () => {
  it("names the account in a compromise alert and tells a cancelled admin change", () => {
    const w = new Watcher({ store: new IndexerStore(":memory:"), sink: new Sink(), rooms: "all" });
    const base = {
      roomId: "a".repeat(64),
      seq: 1,
      block: 1,
      logIndex: 0,
      blockHash: "",
      txHash: "",
      head: "",
    };
    const acct = "ab".repeat(20);
    const mk = (name: string, topics: string[], data: string) => ({
      ...base,
      topics: [topicOf(name), ...topics],
      data,
    });
    const room = `0x${"a".repeat(64)}`;
    const word = `0x${"0".repeat(24)}${acct}${"0".repeat(64)}`;
    expect(
      w.describe(mk("AccountCompromised", [room, `0x${"0".repeat(24)}${acct}`], "0x"))?.message,
    ).toContain(`account 0x${acct}`);
    expect(
      w.describe(mk("CompromiseProposed", [`0x${"9".repeat(64)}`, room], word))?.message,
    ).toContain(`account 0x${acct}`);
    expect(
      w.describe(mk("AdminChangeCancelled", [room, `0x${"0".repeat(24)}${acct}`], "0x"))?.kind,
    ).toBe("admin_change_cancelled");
  });

  it("caps alerts per room per hour with one summary, and the cap resets with the hour", async () => {
    const store = new IndexerStore(":memory:");
    const sink = new Sink();
    const clock = new ManualClock(1_800_000_000);
    const w = new Watcher({ store, sink, rooms: "all", clock, maxPerRoomPerHour: 3 });
    await ingest(store, 0);
    await w.scan();
    await ingest(store, logs.length);
    await w.scan();
    const byRoom = new Map<string, number>();
    for (const a of sink.sent) if (a.roomId) byRoom.set(a.roomId, (byRoom.get(a.roomId) ?? 0) + 1);
    for (const [room, n] of byRoom) expect(n, room).toBeLessThanOrEqual(4); // 3 alerts + 1 summary at most
    const busy = fixture.events
      .filter((e) => ALERTING.has(e.name))
      .reduce((m, e) => m.set(e.roomId, (m.get(e.roomId) ?? 0) + 1), new Map<string, number>());
    expect([...busy.values()].some((n) => n > 3)).toBe(true); // the fixture has a room over the cap
    expect(sink.sent.some((a) => a.kind === "alerts_suppressed")).toBe(true);
  });

  it("a failed send is not counted against the cap twice", async () => {
    const store = new IndexerStore(":memory:");
    const sink = new Sink();
    const w = new Watcher({
      store,
      sink,
      rooms: "all",
      clock: new ManualClock(1_800_000_000),
      maxPerRoomPerHour: 1000,
    });
    await ingest(store, 0);
    await w.scan();
    await ingest(store, logs.length);
    sink.failing = true;
    for (let i = 0; i < 5; i++) await w.scan();
    sink.failing = false;
    await w.scan();
    const expected = fixture.events.filter((e) => ALERTING.has(e.name)).length;
    expect(sink.sent.length).toBe(expected);
  });
});

describe("the key-status stream's own alerts", () => {
  const status = (o: Partial<import("../src/keystatus.js").KeyStatusStatus> = {}) => ({
    cursor: 10,
    accounts: 1,
    suspect: [] as string[],
    lastError: null as string | null,
    unwitnessedRanges: 0,
    ...o,
  });
  const rig = () => {
    const store = new IndexerStore(":memory:");
    const sent: Alert[] = [];
    const clock = new ManualClock(1_800_000_000);
    const w = new Watcher({
      store,
      sink: { send: async (a) => void sent.push(a) },
      rooms: "all",
      clock,
    });
    return { w, sent, clock };
  };
  it("tells a stopped ingestion once, again after the renotify period, and clears when it runs again", async () => {
    const r = rig();
    const bad = status({ lastError: "the raises read do not match\nthe contract's watermark" });
    expect(await r.w.checkKeyStatus(bad)).toBe(1);
    expect(r.sent[0]).toMatchObject({ kind: "keystatus_stopped", severity: "critical" });
    expect(r.sent[0]?.message).not.toContain("\n");
    expect(await r.w.checkKeyStatus(bad)).toBe(0);
    r.clock.advance(86_401);
    expect(await r.w.checkKeyStatus(bad)).toBe(1);
    await r.w.checkKeyStatus(status());
    expect(await r.w.checkKeyStatus(bad)).toBe(1); // cleared, so told again at once
  });
  it("tells suspect accounts as critical and unwitnessed ranges as a warning", async () => {
    const r = rig();
    await r.w.checkKeyStatus(status({ suspect: ["aa", "bb"], unwitnessedRanges: 3 }));
    expect(r.sent.map((a) => [a.kind, a.severity])).toEqual([
      ["keystatus_suspect", "critical"],
      ["keystatus_unwitnessed", "warning"],
    ]);
    expect(r.sent[0]?.message).toContain("2 account(s)");
  });
  it("says nothing for a clean status", async () => {
    const r = rig();
    expect(await r.w.checkKeyStatus(status())).toBe(0);
    expect(r.sent).toEqual([]);
  });
});

describe("endpoints that disagree", () => {
  it("are told apart from a plain failure, as critical, and clear when it works again", async () => {
    const store = new IndexerStore(":memory:");
    const sent: Alert[] = [];
    const clock = new ManualClock(1_800_000_000);
    const w = new Watcher({
      store,
      sink: { send: async (a) => void sent.push(a) },
      rooms: "all",
      clock,
    });
    const st = (lastError: string | null) => ({
      cursor: 1,
      latest: 1,
      lagBlocks: 0,
      suspectRooms: [] as string[],
      lastError,
      verifyErrors: 0,
      getLogsErrors: 0,
    });
    await w.checkHealth(st("chain: endpoints disagree about logHeadOf at block 99"));
    expect(sent.map((a) => a.kind).sort()).toEqual(["endpoints_disagree", "indexer_stopped"]);
    expect(sent.find((a) => a.kind === "endpoints_disagree")?.severity).toBe("critical");
    await w.checkHealth(st(null));
    await w.checkHealth(st("chain: endpoints disagree about logHeadOf at block 100"));
    expect(sent.filter((a) => a.kind === "endpoints_disagree")).toHaveLength(2);
    // a plain failure does not say "disagree"
    const plain = new Watcher({
      store: new IndexerStore(":memory:"),
      sink: { send: async (a) => void sent.push(a) },
      rooms: "all",
      clock,
    });
    sent.length = 0;
    await plain.checkHealth(st("HTTP request failed"));
    expect(sent.map((a) => a.kind)).toEqual(["indexer_stopped"]);
  });
});
