// A regression test on REAL chain data: the four logs of the first demo room's createRoom transaction on diana, and the head the
// deployed contract itself reports for that room. The indexer must fold exactly the head the contract holds, and a node that
// hides or alters any of the four logs must be refused, loudly (an alert), never silently.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { type ChainLog, Ingestor, type LogSource, VerificationFailedError } from "../src/ingest.js";
import { IndexerStore } from "../src/store.js";
import { type Alert, Watcher } from "../src/watcher.js";

const fx = JSON.parse(
  readFileSync(
    join(dirname(fileURLToPath(import.meta.url)), "fixtures", "diana-create-room.json"),
    "utf8",
  ),
) as {
  blockNumber: number;
  blockHash: string;
  roomId: string;
  chainLogHead: { head: string; seq: number };
  logs: { logIndex: number; txHash: string; topics: `0x${string}`[]; data: `0x${string}` }[];
};
const START = fx.blockNumber - 5;
const LOGS: ChainLog[] = fx.logs.map((l) => ({
  block: fx.blockNumber,
  blockHash: fx.blockHash,
  logIndex: l.logIndex,
  txHash: l.txHash,
  topics: l.topics,
  data: l.data,
}));
const source = (view: (l: ChainLog[]) => ChainLog[], latest = fx.blockNumber + 3): LogSource => ({
  latestBlock: async () => latest,
  blockHash: async (b) =>
    b === fx.blockNumber ? fx.blockHash : `0x${b.toString(16).padStart(64, "0")}`,
  getLogs: async (from, to) => view(LOGS.filter((l) => l.block >= from && l.block <= to)),
});
// what the deployed contract says about this room, as of its creation block (and after: nothing else happened)
const heads = {
  logHeadOf: async (room: string) =>
    room === fx.roomId
      ? { head: fx.chainLogHead.head, seq: BigInt(fx.chainLogHead.seq) }
      : { head: "0".repeat(64), seq: 0n },
};
const mk = (view: (l: ChainLog[]) => ChainLog[] = (l) => l) => {
  const store = new IndexerStore(":memory:");
  return { store, ing: new Ingestor({ store, source: source(view), heads, startBlock: START }) };
};

describe("the first demo room on diana", () => {
  it("is folded to exactly the head the deployed contract reports", async () => {
    const { store, ing } = mk();
    expect((await ing.step()).events).toBe(4);
    const room = store.room(fx.roomId);
    expect(room).toMatchObject({ seq: 4, head: fx.chainLogHead.head, suspect: false });
    expect(store.events(fx.roomId, 0, 10).map((e) => e.seq)).toEqual([1, 2, 3, 4]);
    expect(ing.status().suspectRooms).toEqual([]);
  });

  it("refuses a node that hides one of the four logs, and says so", async () => {
    for (let hide = 0; hide < 4; hide++) {
      const { store, ing } = mk((l) => l.filter((_, i) => i !== hide));
      await expect(ing.step(), `log ${hide} hidden`).rejects.toBeInstanceOf(
        VerificationFailedError,
      );
      expect(store.room(fx.roomId)).toBeUndefined();
      expect(ing.status().lastError).toMatch(/log head/);
    }
  });

  it("refuses a node that alters a log's data, and one that adds a log", async () => {
    const altered = mk((l) =>
      l.map((x, i) =>
        i === 1
          ? { ...x, data: `0x${"00".repeat((x.data.length - 2) / 2 || 1)}` as `0x${string}` }
          : x,
      ),
    );
    await expect(altered.ing.step()).rejects.toBeInstanceOf(VerificationFailedError);
    const extra = mk((l) => [...l, { ...(l[0] as ChainLog), logIndex: 9 }]);
    await expect(extra.ing.step()).rejects.toThrow();
    expect(extra.store.room(fx.roomId)).toBeUndefined();
  });

  it("raises an alert when the logs do not add up to the contract's head: never silent", async () => {
    const { ing } = mk((l) => l.slice(0, 3)); // a node that leaves out the last log
    await ing.step().catch(() => undefined);
    const sent: Alert[] = [];
    const w = new Watcher({
      store: new IndexerStore(":memory:"),
      sink: { send: async (a) => void sent.push(a) },
      rooms: "all",
      clock: new ManualClock(1_800_000_000),
    });
    await w.checkHealth(ing.status());
    const stopped = sent.find((a) => a.kind === "indexer_stopped");
    expect(stopped?.severity).toBe("critical");
    expect(stopped?.message).toContain("log head");
  });

  it("an honest node after a lying one repairs it with nothing stored in between", async () => {
    let honest = false;
    const store = new IndexerStore(":memory:");
    const src: LogSource = {
      latestBlock: async () => fx.blockNumber + 3,
      blockHash: async (b) =>
        b === fx.blockNumber ? fx.blockHash : `0x${b.toString(16).padStart(64, "0")}`,
      getLogs: async (from, to) => {
        const l = LOGS.filter((x) => x.block >= from && x.block <= to);
        return honest ? l : l.slice(1);
      },
    };
    const ing = new Ingestor({ store, source: src, heads, startBlock: START });
    await expect(ing.step()).rejects.toBeInstanceOf(VerificationFailedError);
    expect(store.rooms()).toHaveLength(0);
    honest = true;
    await ing.step();
    expect(store.room(fx.roomId)).toMatchObject({ seq: 4, head: fx.chainLogHead.head });
  });
});

describe("health tells what the store holds", () => {
  it("counts the rooms, so 'nothing happened' is told apart from 'nothing was read'", async () => {
    const { createIndexerApp } = await import("../src/app.js");
    const { store, ing } = mk();
    const app = createIndexerApp({
      store,
      status: () => ing.status(),
      maxLagBlocks: 100,
      trustedCidrs: [],
      perClientPerMinute: 1000,
      peerAddress: () => "203.0.113.5",
    });
    expect(((await (await app.request("/health")).json()) as { rooms: number }).rooms).toBe(0);
    await ing.step();
    expect(((await (await app.request("/health")).json()) as { rooms: number }).rooms).toBe(1);
  });
});
