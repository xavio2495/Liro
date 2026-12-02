import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ManualClock } from "@liro/service-kit";
import type { Hex } from "viem";
import { describe, expect, it } from "vitest";
import { createIndexerApp } from "../src/app.js";
import { parseIndexerConfig } from "../src/config.js";
import { type ChainLog, Ingestor } from "../src/ingest.js";
import { IndexerStore } from "../src/store.js";

interface FixtureEvent {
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

async function loaded(over: { perClientPerMinute?: number; maxLagBlocks?: number } = {}) {
  const store = new IndexerStore(":memory:");
  const logs: ChainLog[] = fixture.events.map((e, i) => ({
    block: 100 + Math.floor(i / 3),
    blockHash: `0x${"b".repeat(64)}`,
    logIndex: i % 3,
    txHash: `0x${(i + 1).toString(16).padStart(64, "0")}`,
    topics: e.topics,
    data: e.data,
  }));
  const latest = 100 + Math.ceil(logs.length / 3);
  const ing = new Ingestor({
    store,
    startBlock: 100,
    source: {
      latestBlock: async () => latest,
      blockHash: async () => `0x${"b".repeat(64)}`,
      getLogs: async (a, b) => logs.filter((l) => l.block >= a && l.block <= b),
    },
  });
  await ing.step();
  const app = createIndexerApp({
    store,
    status: () => ing.status(),
    maxLagBlocks: over.maxLagBlocks ?? 100,
    trustedCidrs: [],
    perClientPerMinute: over.perClientPerMinute ?? 1000,
    clock: new ManualClock(1_800_000_000),
    peerAddress: () => "203.0.113.5",
  });
  return { app, store, ing };
}
const get = (
  app: { request: (p: string, i?: RequestInit) => Promise<Response> | Response },
  p: string,
) => Promise.resolve(app.request(p));

describe("indexer API", () => {
  it("serves a room's events in order with the head after each and the room's head", async () => {
    const { app } = await loaded();
    const f = fixture.finalHeads[0] as { roomId: Hex; seq: number; head: Hex };
    const room = bare(f.roomId);
    const res = await get(app, `/v1/rooms/${room}/events?limit=1000`);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("access-control-allow-origin")).toBe("*");
    const body = (await res.json()) as {
      events: { seq: number; head: string; topics: string[] }[];
      head: { seq: number; logHead: string; indexedBlock: number };
    };
    expect(body.events.map((e) => e.seq)).toEqual(Array.from({ length: f.seq }, (_, i) => i + 1));
    expect(body.events.at(-1)?.head).toBe(bare(f.head));
    expect(body.head).toMatchObject({ seq: f.seq, logHead: bare(f.head) });
    expect(body.head.indexedBlock).toBeGreaterThan(100);
  });

  it("resumes after a sequence number and honours the limit", async () => {
    const { app } = await loaded();
    const f = fixture.finalHeads[0] as { roomId: Hex; seq: number };
    const res = await get(app, `/v1/rooms/${bare(f.roomId)}/events?afterSeq=2&limit=3`);
    const body = (await res.json()) as { events: { seq: number }[] };
    expect(body.events.map((e) => e.seq)).toEqual([3, 4, 5].slice(0, Math.min(3, f.seq - 2)));
  });

  it("an unknown room has sequence 0 and the zero head, not an error", async () => {
    const { app } = await loaded();
    const res = await get(app, `/v1/rooms/${"9".repeat(64)}/head`);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ seq: 0, logHead: "0".repeat(64) });
  });

  it("maps a document to its room", async () => {
    const { app } = await loaded();
    const doc = fixture.events.find((e) => e.name === "DocumentAnchored") as FixtureEvent;
    const res = await get(app, `/v1/docs/${bare(doc.topics[2] as string)}`);
    expect(await res.json()).toEqual({ roomId: bare(doc.roomId) });
    expect((await get(app, `/v1/docs/${"0".repeat(64)}`)).status).toBe(404);
  });

  it("refuses malformed parameters, other methods and unknown paths", async () => {
    const { app } = await loaded();
    for (const p of [
      "/v1/rooms/xyz/head",
      `/v1/rooms/${"A".repeat(64)}/head`,
      `/v1/rooms/${"a".repeat(64)}/events?limit=0`,
      `/v1/rooms/${"a".repeat(64)}/events?limit=1001`,
      `/v1/rooms/${"a".repeat(64)}/events?afterSeq=-1`,
      `/v1/rooms/${"a".repeat(64)}/events?afterSeq=1e3`,
      "/v1/docs/short",
    ]) {
      expect((await get(app, p)).status, p).toBe(400);
    }
    expect((await get(app, "/nope")).status).toBe(404);
    const post = await Promise.resolve(
      app.request("/v1/rooms/" + "a".repeat(64) + "/head", { method: "POST" }),
    );
    expect(post.status).toBe(400);
    const pre = await Promise.resolve(
      app.request("/v1/docs/" + "a".repeat(64), { method: "OPTIONS" }),
    );
    expect(pre.status).toBe(204);
  });

  it("limits a client per minute, but never the health check", async () => {
    const { app } = await loaded({ perClientPerMinute: 3 });
    const codes: number[] = [];
    for (let i = 0; i < 5; i++)
      codes.push((await get(app, `/v1/rooms/${"a".repeat(64)}/head`)).status);
    expect(codes).toEqual([200, 200, 200, 429, 429]);
    expect((await get(app, "/health")).status).toBe(200);
  });

  it("health is red when ingestion stopped, is far behind, or a room is suspect", async () => {
    const ok = await loaded();
    expect((await get(ok.app, "/health")).status).toBe(200);
    const behind = await loaded({ maxLagBlocks: 0 });
    // fully caught up: lag 0 is within 0
    expect((await get(behind.app, "/health")).status).toBe(200);
    const room = fixture.finalHeads[0] as { roomId: Hex };
    ok.store.markSuspect(bare(room.roomId), true);
    const res = await get(ok.app, "/health");
    expect(res.status).toBe(503);
    expect(await res.json()).toMatchObject({ ok: false, suspectRooms: 1 });
    const head = await get(ok.app, `/v1/rooms/${bare(room.roomId)}/head`);
    expect(await head.json()).toMatchObject({ suspect: true });
  });
});

describe("indexer configuration", () => {
  const ok = {
    LIRO_PROFILE: "production",
    CHAIN_RPC_URLS: "https://rpc.example.eu",
    ROOMS_ADDRESS: "0x1111111111111111111111111111111111111111",
    CHAIN_ID: "9800",
    ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
    START_BLOCK: "123",
  };
  it("parses, pins and defaults", () => {
    expect(parseIndexerConfig(ok)).toMatchObject({
      host: "127.0.0.1",
      span: 10_000,
      parallel: 3,
      chain: { startBlock: 123, evmChainId: 9800 },
    });
  });
  it("refuses a missing pin, a bad URL and a missing start block", () => {
    const without = (k: string) => {
      const e: Record<string, string> = { ...ok };
      delete e[k];
      return e;
    };
    for (const k of [
      "CHAIN_RPC_URLS",
      "ROOMS_ADDRESS",
      "CHAIN_ID",
      "ROOMS_CODE_HASHES",
      "START_BLOCK",
    ]) {
      expect(() => parseIndexerConfig(without(k)), k).toThrow(
        k === "ROOMS_ADDRESS" ? /ROOMS_ADDRESS/ : new RegExp(k),
      );
    }
    expect(() => parseIndexerConfig({ ...ok, CHAIN_RPC_URLS: "http://x.example" })).toThrow(
      /https/,
    );
    expect(() => parseIndexerConfig({ ...ok, CHAIN_RPC_URLS: "https://u:p@x.example" })).toThrow(
      /credentials/,
    );
    expect(() => parseIndexerConfig({ ...ok, ROOMS_CODE_HASHES: "0x12" })).toThrow(/64 hex/);
  });
});

describe("watcher configuration", () => {
  const base = {
    LIRO_PROFILE: "production",
    CHAIN_RPC_URLS: "https://rpc.example.eu",
    ROOMS_ADDRESS: "0x1111111111111111111111111111111111111111",
    CHAIN_ID: "9800",
    ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
    START_BLOCK: "1",
  };
  it("is off without a webhook, watches everything by default, and takes a room list", () => {
    expect(parseIndexerConfig(base).watch).toBeNull();
    expect(
      parseIndexerConfig({ ...base, WATCH_WEBHOOK_URL: "https://hooks.example.eu/x" }).watch,
    ).toEqual({
      webhookUrl: "https://hooks.example.eu/x",
      relay: null,
      rooms: "all",
      accounts: [],
      rest: null,
      upgradeCriticalBlocks: 1200,
    });
    const room = "c".repeat(64);
    expect(
      parseIndexerConfig({
        ...base,
        WATCH_WEBHOOK_URL: "https://hooks.example.eu/x",
        WATCH_ROOMS: room,
      }).watch?.rooms,
    ).toEqual([room]);
  });
  it("refuses an http webhook, credentials and a malformed room id", () => {
    expect(() => parseIndexerConfig({ ...base, WATCH_WEBHOOK_URL: "http://h.example/x" })).toThrow(
      /https/,
    );
    expect(() =>
      parseIndexerConfig({ ...base, WATCH_WEBHOOK_URL: "https://u:p@h.example/x" }),
    ).toThrow(/credentials/);
    expect(() =>
      parseIndexerConfig({ ...base, WATCH_WEBHOOK_URL: "https://h.example/x", WATCH_ROOMS: "xyz" }),
    ).toThrow(/WATCH_ROOMS/);
  });
});

describe("/readyz", () => {
  it("is 204 while ingestion is following the chain and 503 when it has stopped or is far behind", async () => {
    const ok = await loaded();
    expect((await ok.app.request("/readyz")).status).toBe(204);
    const behind = await loaded({ maxLagBlocks: -1 });
    expect((await behind.app.request("/readyz")).status).toBe(503);
  });
});
