import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Hex } from "viem";
import { describe, expect, it } from "vitest";
import {
  type ChainLog,
  type HeadSource,
  Ingestor,
  type LogSource,
  VerificationFailedError,
} from "../src/ingest.js";
import { IndexerStore } from "../src/store.js";

interface FixtureEvent {
  index: number;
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
) as { events: FixtureEvent[]; finalHeads: { roomId: Hex; seq: number; head: Hex }[] };

const bare = (h: string) => h.toLowerCase().replace(/^0x/, "");
const PER_BLOCK = 3;
const START = 100;
const hashOf = (block: number) => `0x${block.toString(16).padStart(64, "0")}`;
const LOGS: ChainLog[] = fixture.events.map((e, i) => ({
  block: START + Math.floor(i / PER_BLOCK),
  blockHash: hashOf(START + Math.floor(i / PER_BLOCK)),
  logIndex: i % PER_BLOCK,
  txHash: `0x${(i + 1).toString(16).padStart(64, "0")}`,
  topics: e.topics,
  data: e.data,
}));
const LAST_BLOCK = Math.max(...LOGS.map((l) => l.block));

/** a source whose answers a test can bend: `view` decides which logs a getLogs call returns */
function source(view: (l: ChainLog) => ChainLog | null, latest = LAST_BLOCK + 1) {
  const s: LogSource & { latest: number; view: typeof view } = {
    latest,
    view,
    async latestBlock() {
      return s.latest;
    },
    async blockHash(b) {
      return hashOf(b);
    },
    async getLogs(from, to) {
      return LOGS.filter((l) => l.block >= from && l.block <= to)
        .map((l) => s.view(l))
        .filter((l): l is ChainLog => l !== null);
    },
  };
  return s;
}
const heads: HeadSource = {
  async logHeadOf(room) {
    const f = fixture.finalHeads.find((x) => bare(x.roomId) === room);
    return f ? { head: f.head, seq: BigInt(f.seq) } : { head: `0x${"0".repeat(64)}`, seq: 0n };
  },
};
const suspects = (store: IndexerStore) =>
  store
    .rooms()
    .filter((r) => r.suspect)
    .map((r) => r.roomId);

describe("a node that does not tell the whole truth", () => {
  it("an event the node leaves out is never stored: the range is refused, not accepted and flagged", async () => {
    const store = new IndexerStore(":memory:");
    const skip = LOGS[7] as ChainLog;
    const ing = new Ingestor({
      store,
      source: source((l) => (l === skip ? null : l)),
      heads,
      startBlock: START,
    });
    await expect(ing.step()).rejects.toBeInstanceOf(VerificationFailedError);
    expect(store.rooms()).toHaveLength(0);
    expect(store.cursor()).toBeNull();
  });

  it("a changed event body that keeps its hashes is refused by the head check before anything is stored", async () => {
    const store = new IndexerStore(":memory:");
    const target = LOGS[9] as ChainLog;
    const altered = {
      ...target,
      data: `0x${"00".repeat((target.data.length - 2) / 2 || 1)}` as `0x${string}`,
    };
    const ing = new Ingestor({
      store,
      source: source((l) => (l === target ? altered : l)),
      heads,
      startBlock: START,
    });
    await expect(ing.step()).rejects.toBeInstanceOf(VerificationFailedError);
    expect(store.rooms()).toHaveLength(0);
  });

  // Fixed (IDX-2): a range is checked against the contract before it is stored, so a bad answer leaves nothing behind (reported to dev-3): nothing repairs a store that took one bad answer. The viem source takes each call from
  // "the first endpoint that answers", so the block number can come from a node that is ahead and the logs from one that
  // lags; the cursor then moves past blocks whose logs were never read. Once that is more than the 12 re-read blocks
  // behind, the missing events are never fetched, and every later event of those rooms folds at the wrong sequence number:
  // the rooms stay suspect for ever (the chain agrees with itself, the indexer does not).
  it("a room recovers once an honest node answers: events missed by a lagging node are fetched later", async () => {
    const store = new IndexerStore(":memory:");
    const lagging = source((l) => (l.block <= START ? l : null)); // sees only the first block, claims the latest height
    const ing = new Ingestor({ store, source: lagging, heads, startBlock: START });
    await expect(ing.step()).rejects.toBeInstanceOf(VerificationFailedError);
    lagging.view = (l) => l; // the node catches up (or the next call goes to a healthy one)
    lagging.latest = LAST_BLOCK + 200;
    await ing.step();
    expect(suspects(store)).toEqual([]);
    for (const f of fixture.finalHeads)
      expect(store.room(bare(f.roomId))).toMatchObject({ seq: f.seq, head: bare(f.head) });
  });

  it("a suspect room recovers once the node tells the truth about the event it changed", async () => {
    const store = new IndexerStore(":memory:");
    const target = LOGS[9] as ChainLog;
    const altered = {
      ...target,
      data: `0x${"00".repeat((target.data.length - 2) / 2 || 1)}` as `0x${string}`,
    };
    const s = source((l) => (l === target ? altered : l));
    const ing = new Ingestor({ store, source: s, heads, startBlock: START });
    await expect(ing.step()).rejects.toBeInstanceOf(VerificationFailedError);
    s.view = (l) => l;
    s.latest = LAST_BLOCK + 5;
    await ing.step(); // the stored copy is within the re-read window and is now honestly re-read
    expect(suspects(store)).toEqual([]);
  });
});
