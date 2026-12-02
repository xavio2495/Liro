import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ManualClock } from "@liro/service-kit";
import type { Hex } from "viem";
import { afterEach, describe, expect, it } from "vitest";
import { createIndexerApp } from "../src/app.js";
import { type ChainLog, Ingestor } from "../src/ingest.js";
import { LogFold } from "../src/logfold.js";
import {
  listSnapshots,
  readSnapshotFile,
  type SnapshotHead,
  writeSnapshots,
} from "../src/snapshots.js";
import { IndexerStore } from "../src/store.js";

interface FixtureEvent {
  topics: Hex[];
  data: Hex;
  roomId: Hex;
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
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function loaded() {
  const store = new IndexerStore(":memory:");
  const logs: ChainLog[] = fixture.events.map((e, i) => ({
    block: 100 + Math.floor(i / 3),
    blockHash: `0x${"b".repeat(64)}`,
    logIndex: i % 3,
    txHash: `0x${(i + 1).toString(16).padStart(64, "0")}`,
    topics: e.topics,
    data: e.data,
  }));
  const ing = new Ingestor({
    store,
    startBlock: 100,
    source: {
      latestBlock: async () => 100 + Math.ceil(logs.length / 3),
      blockHash: async () => `0x${"b".repeat(64)}`,
      getLogs: async (a, b) => logs.filter((l) => l.block >= a && l.block <= b),
    },
  });
  await ing.step();
  const dir = mkdtempSync(join(tmpdir(), "liro-snap-"));
  dirs.push(dir);
  return { store, dir, ing };
}

describe("snapshots", () => {
  it("a room's history can be rebuilt from the files alone and re-folds to the contract's head", async () => {
    const { store, dir } = await loaded();
    writeSnapshots(store, dir, 5);
    const f = fixture.finalHeads.reduce((a, b) => (b.seq > a.seq ? b : a));
    const room = bare(f.roomId);
    const head = JSON.parse(readFileSync(join(dir, room, "head.json"), "utf8")) as SnapshotHead;
    expect(head).toMatchObject({ roomId: room, seq: f.seq, logHead: bare(f.head) });
    expect(head.files.length).toBeGreaterThan(1);
    // the client's way: read each file, check its hash, fold the events, compare with the head
    const fold = new LogFold();
    for (const file of head.files) {
      const raw = readFileSync(join(dir, room, file.name));
      expect(createHash("sha256").update(raw).digest("hex")).toBe(file.sha256);
      for (const e of (
        JSON.parse(raw.toString("utf8")) as { events: { topics: Hex[]; data: Hex }[] }
      ).events) {
        fold.add({ topics: e.topics, data: e.data });
      }
    }
    // a room's events are folded without the other rooms' proposals: cancels need the proposal that opened them
    expect(fold.headOf(`0x${room}`).seq).toBe(f.seq);
    expect(fold.headOf(`0x${room}`).head).toBe(f.head);
  });

  it("full chunks are written once and never changed; the last partial chunk grows", async () => {
    const { store, dir } = await loaded();
    writeSnapshots(store, dir, 5);
    const f = fixture.finalHeads.reduce((a, b) => (b.seq > a.seq ? b : a));
    const room = bare(f.roomId);
    const first = join(dir, room, "events-1.json");
    writeFileSync(first, readFileSync(first, "utf8")); // same bytes, new mtime marker
    const before = readFileSync(first);
    const r = writeSnapshots(store, dir, 5);
    expect(readFileSync(first).equals(before)).toBe(true);
    expect(r.files).toBeLessThan(fixture.finalHeads.length * 3); // little was rewritten
    const files = readdirSync(join(dir, room));
    expect(files).toContain("head.json");
    expect(files.filter((n) => n.startsWith("events-")).length).toBe(Math.ceil(f.seq / 5));
  });

  it("does not publish a suspect room", async () => {
    const { store, dir } = await loaded();
    const f = fixture.finalHeads[0] as { roomId: Hex };
    store.markSuspect(bare(f.roomId), true);
    writeSnapshots(store, dir);
    expect(listSnapshots(dir).map((s) => s.roomId)).not.toContain(bare(f.roomId));
    expect(listSnapshots(dir).length).toBe(fixture.finalHeads.length - 1);
  });

  it("serves snapshots through the API with the right cache headers, and refuses anything else", async () => {
    const { store, dir, ing } = await loaded();
    writeSnapshots(store, dir, 5);
    const app = createIndexerApp({
      store,
      status: () => ing.status(),
      maxLagBlocks: 100,
      trustedCidrs: [],
      perClientPerMinute: 1000,
      snapshotDir: dir,
      clock: new ManualClock(1_800_000_000),
      peerAddress: () => "203.0.113.7",
    });
    const f = fixture.finalHeads.reduce((a, b) => (b.seq > a.seq ? b : a));
    const room = bare(f.roomId);
    const list = (await (await app.request("/v1/snapshots")).json()) as {
      roomId: string;
      sha256: string;
    }[];
    expect(list.length).toBe(fixture.finalHeads.length);
    const headRes = await app.request(`/v1/snapshots/${room}/head.json`);
    expect(headRes.headers.get("cache-control")).toBe("no-store");
    const raw = Buffer.from(await headRes.arrayBuffer());
    expect(createHash("sha256").update(raw).digest("hex")).toBe(
      list.find((l) => l.roomId === room)?.sha256,
    );
    expect(
      (await app.request(`/v1/snapshots/${room}/events-1.json`)).headers.get("cache-control"),
    ).toContain("immutable");
    for (const bad of [
      `/v1/snapshots/${room}/..%2Fhead.json`,
      `/v1/snapshots/${room}/events-0.json`,
      `/v1/snapshots/${room}/other.json`,
      `/v1/snapshots/xyz/head.json`,
      `/v1/snapshots/${"9".repeat(64)}/head.json`,
    ]) {
      expect((await app.request(bad)).status, bad).toBe(404);
    }
    expect(readSnapshotFile(dir, room, "../../etc/passwd")).toBeNull();
  });
});
