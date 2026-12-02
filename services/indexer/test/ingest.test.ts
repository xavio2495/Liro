import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Hex } from "viem";
import { describe, expect, it } from "vitest";
import {
  type ChainLog,
  type HeadSource,
  HistoryChangedError,
  Ingestor,
  type LogSource,
  VerificationFailedError,
  VerificationUnavailableError,
} from "../src/ingest.js";
import { IndexerStore, type StoredEvent } from "../src/store.js";

interface FixtureEvent {
  index: number;
  name: string;
  roomId: Hex;
  topics: Hex[];
  data: Hex;
  seq: number;
  headAfter: Hex;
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
) as { events: FixtureEvent[]; finalHeads: { roomId: Hex; seq: number; head: Hex }[] };

const bare = (h: string) => h.toLowerCase().replace(/^0x/, "");
const PER_BLOCK = 3;
const START = 100;
const hashOf = (block: number, salt = "") => `0x${(block.toString(16) + salt).padStart(64, "0")}`;

/** The fixture's events laid out on a chain: three per block from block 100. */
function chain(events: FixtureEvent[] = fixture.events, salt = "") {
  const logs: ChainLog[] = events.map((e, i) => ({
    block: START + Math.floor(i / PER_BLOCK),
    blockHash: hashOf(START + Math.floor(i / PER_BLOCK), salt),
    logIndex: i % PER_BLOCK,
    txHash: `0x${(i + 1).toString(16).padStart(64, "0")}`,
    topics: e.topics,
    data: e.data,
  }));
  return logs;
}
function source(logs: ChainLog[], o: { maxSpan?: number; head?: { value: number } } = {}) {
  const calls: [number, number][] = [];
  const s: LogSource & { calls: typeof calls; latest: number } = {
    calls,
    latest: Math.max(...logs.map((l) => l.block)) + 1,
    async latestBlock() {
      return s.latest;
    },
    async blockHash(b) {
      return hashOf(b);
    },
    async getLogs(from, to) {
      calls.push([from, to]);
      if (o.maxSpan !== undefined && to - from + 1 > o.maxSpan) throw new Error("range too large");
      return logs.filter((l) => l.block >= from && l.block <= to);
    },
  };
  return s;
}
const heads = (): HeadSource & { asked: string[] } => {
  const asked: string[] = [];
  return {
    asked,
    async logHeadOf(room) {
      asked.push(room);
      const f = fixture.finalHeads.find((x) => bare(x.roomId) === room);
      return f ? { head: f.head, seq: BigInt(f.seq) } : { head: `0x${"0".repeat(64)}`, seq: 0n };
    },
  };
};

describe("Ingestor", () => {
  it("stores every event with the contract's own head after it, and ends on each room's logHeadOf", async () => {
    const store = new IndexerStore(":memory:");
    const h = heads();
    const ing = new Ingestor({ store, source: source(chain()), heads: h, startBlock: START });
    const r = await ing.step();
    expect(r.events).toBe(fixture.events.length);
    for (const f of fixture.finalHeads) {
      const room = store.room(bare(f.roomId));
      expect(room).toMatchObject({ seq: f.seq, head: bare(f.head), suspect: false });
    }
    const first = fixture.events[0] as FixtureEvent;
    const stored = store.events(bare(first.roomId), 0, 1000);
    expect(stored[0]).toMatchObject({ seq: 1, head: bare(first.headAfter) });
    expect(new Set(h.asked).size).toBe(fixture.finalHeads.length);
  });

  it("resumes from its cursor, re-reads the last blocks without storing anything twice", async () => {
    const store = new IndexerStore(":memory:");
    const logs = chain();
    const half = logs.slice(0, 15);
    const s = source(half);
    await new Ingestor({ store, source: s, startBlock: START }).step();
    const afterFirst = store.rooms().reduce((n, r) => n + r.seq, 0);
    // a fresh process (a new fold, restored from the store) sees the rest of the chain
    const s2 = source(logs);
    const ing = new Ingestor({ store, source: s2, heads: heads(), startBlock: START, reread: 4 });
    const r = await ing.step();
    expect(r.events).toBe(logs.length - 15);
    expect(s2.calls[0]?.[0]).toBeLessThan(START + 5); // re-read a few blocks behind the cursor
    expect(store.rooms().reduce((n, x) => n + x.seq, 0)).toBe(logs.length);
    expect(afterFirst).toBe(15);
    for (const f of fixture.finalHeads) expect(store.room(bare(f.roomId))?.suspect).toBe(false);
  });

  it("splits a range the node refuses as too large, and reads spans in parallel groups", async () => {
    const store = new IndexerStore(":memory:");
    const s = source(chain(), { maxSpan: 3 });
    const ing = new Ingestor({ store, source: s, startBlock: START, span: 8, parallel: 2 });
    await ing.step();
    expect(store.rooms().reduce((n, r) => n + r.seq, 0)).toBe(fixture.events.length);
    expect(ing.status().cursor).toBe(s.latest);
    expect(Math.max(...s.calls.map(([a, b]) => b - a + 1))).toBeLessThanOrEqual(8);
    expect(ing.status().getLogsErrors).toBeGreaterThan(0);
  });

  it("refuses to store a range whose heads the contract disproves, and stores it once they agree", async () => {
    const store = new IndexerStore(":memory:");
    const room = fixture.finalHeads[0] as { roomId: Hex; seq: number; head: Hex };
    let lie = true;
    const liar: HeadSource = {
      async logHeadOf(r) {
        const f = fixture.finalHeads.find((x) => bare(x.roomId) === r) as {
          seq: number;
          head: Hex;
        };
        return r === bare(room.roomId) && lie
          ? { head: `0x${"9".repeat(64)}`, seq: BigInt(f.seq) }
          : { head: f.head, seq: BigInt(f.seq) };
      },
    };
    const s = source(chain());
    let penalised = 0;
    s.penalize = () => {
      penalised++;
    };
    const ing = new Ingestor({ store, source: s, heads: liar, startBlock: START });
    await expect(ing.step()).rejects.toBeInstanceOf(VerificationFailedError);
    expect(store.rooms()).toHaveLength(0);
    expect(store.cursor()).toBeNull();
    expect(penalised).toBe(1); // the source is told to prefer another endpoint
    expect(ing.status().lastError).toMatch(/log head/);
    lie = false;
    await ing.step();
    expect(ing.status().lastError).toBeNull();
    expect(store.room(bare(room.roomId))).toMatchObject({ seq: room.seq, head: bare(room.head) });
  });

  it("a contract that cannot be asked means nothing is stored yet, not that the range is trusted", async () => {
    const store = new IndexerStore(":memory:");
    let down = true;
    const flaky: HeadSource = {
      async logHeadOf(r) {
        if (down) throw new Error("rpc down");
        const f = fixture.finalHeads.find((x) => bare(x.roomId) === r) as {
          seq: number;
          head: Hex;
        };
        return { head: f.head, seq: BigInt(f.seq) };
      },
    };
    const ing = new Ingestor({ store, source: source(chain()), heads: flaky, startBlock: START });
    await expect(ing.step()).rejects.toBeInstanceOf(VerificationUnavailableError);
    expect(store.rooms()).toHaveLength(0);
    expect(ing.status().verifyErrors).toBe(1);
    down = false;
    await ing.step();
    expect(store.rooms().length).toBe(fixture.finalHeads.length);
  });

  it("audit marks a damaged stored room suspect and clears it when the chain agrees", async () => {
    const store = new IndexerStore(":memory:");
    const ing = new Ingestor({ store, source: source(chain()), heads: heads(), startBlock: START });
    await ing.step();
    const room = bare((fixture.finalHeads[0] as { roomId: string }).roomId);
    expect(await ing.audit()).toEqual({ checked: fixture.finalHeads.length, suspect: [] });
    // damage: the stored head of one room no longer matches the contract's
    store.insert({
      ...(store.events(room, 0, 1)[0] as StoredEvent),
      seq: 9999,
      block: 1,
      logIndex: 99,
      head: "5".repeat(64),
    });
    expect((await ing.audit()).suspect).toEqual([room]);
    expect(ing.status().suspectRooms).toEqual([room]);
  });

  it("a re-read event with the same hashes but another body is a changed history", async () => {
    const store = new IndexerStore(":memory:");
    await new Ingestor({ store, source: source(chain()), startBlock: START }).step();
    const altered = chain().map((l, i) =>
      i === 4 ? { ...l, data: `0x${"00".repeat(32)}` as Hex } : l,
    );
    const ing = new Ingestor({ store, source: source(altered), startBlock: START, reread: 1000 });
    await expect(ing.step()).rejects.toBeInstanceOf(HistoryChangedError);
  });

  it("an unknown event stops ingestion and leaves nothing half-stored", async () => {
    const store = new IndexerStore(":memory:");
    const logs = chain();
    const bad: ChainLog = {
      block: START,
      blockHash: hashOf(START),
      logIndex: 2,
      txHash: `0x${"ee".repeat(32)}`,
      topics: [`0x${"ab".repeat(32)}`],
      data: "0x",
    };
    const mixed = [...logs.slice(0, 2), bad];
    const ing = new Ingestor({ store, source: source(mixed), startBlock: START });
    await expect(ing.step()).rejects.toThrow(/does not declare/);
    expect(store.rooms()).toHaveLength(0);
    expect(store.cursor()).toBeNull();
    expect(ing.status().lastError).toMatch(/does not declare/);
  });

  it("a block hash that no longer matches what was stored is a changed history, not a silent overwrite", async () => {
    const store = new IndexerStore(":memory:");
    await new Ingestor({ store, source: source(chain()), startBlock: START }).step();
    const forked = chain(fixture.events, "ff");
    const ing = new Ingestor({ store, source: source(forked), startBlock: START, reread: 1000 });
    await expect(ing.step()).rejects.toBeInstanceOf(HistoryChangedError);
  });

  it("restores room heads and open proposals after a restart, so a cancel finds its room", async () => {
    const store = new IndexerStore(":memory:");
    const logs = chain();
    const cancelAt = fixture.events.findIndex((e) => e.name === "RoleChangeCancelled");
    expect(cancelAt).toBeGreaterThan(0);
    // the first process has seen whole blocks only, and stops before the block that holds the cancel
    const cut = Math.floor(cancelAt / PER_BLOCK) * PER_BLOCK;
    const proposedAt = fixture.events.findIndex((e) => e.name === "RoleChangeProposed");
    expect(proposedAt).toBeGreaterThanOrEqual(0);
    expect(proposedAt).toBeLessThan(cut);
    const first = source(logs.slice(0, cut));
    first.latest = START + cut / PER_BLOCK - 1;
    await new Ingestor({ store, source: first, startBlock: START }).step();
    const ing = new Ingestor({
      store,
      source: source(logs),
      heads: heads(),
      startBlock: START,
      reread: 1,
    });
    await ing.step();
    for (const f of fixture.finalHeads)
      expect(store.room(bare(f.roomId))).toMatchObject({ seq: f.seq, head: bare(f.head) });
  });

  it("records which room a document belongs to", async () => {
    const store = new IndexerStore(":memory:");
    await new Ingestor({ store, source: source(chain()), startBlock: START }).step();
    const doc = fixture.events.find((e) => e.name === "DocumentAnchored") as FixtureEvent;
    expect(store.roomOfDoc(bare(doc.topics[2] as string))).toBe(bare(doc.roomId));
    expect(store.roomOfDoc("0".repeat(64))).toBeUndefined();
  });
});
