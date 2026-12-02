import { ManualClock, Windows } from "@liro/service-kit";
import { describe, expect, it, vi } from "vitest";
import { createIndexerApp } from "../src/app.js";
import { IndexerStore } from "../src/store.js";

const status = () => ({
  cursor: 0,
  latest: 0,
  lagBlocks: 0,
  suspectRooms: [],
  lastError: null,
  verifyErrors: 0,
  getLogsErrors: 0,
});
function app(clock: ManualClock, ip: () => string) {
  return createIndexerApp({
    store: new IndexerStore(":memory:"),
    status,
    maxLagBlocks: 100,
    trustedCidrs: [],
    perClientPerMinute: 60,
    clock,
    peerAddress: () => ip(),
  });
}
const get = (a: ReturnType<typeof app>, path: string) =>
  a.fetch(new Request(`http://idx.test${path}`));

describe("indexer API", () => {
  it("only GET is answered, ids and numbers are strict, and an unknown room is known:false rather than an empty success", async () => {
    const a = app(new ManualClock(1_800_000_000), () => "203.0.113.1");
    expect((await a.fetch(new Request("http://idx.test/health", { method: "POST" }))).status).toBe(
      400,
    );
    for (const p of [
      "/v1/rooms/ABC/head",
      `/v1/rooms/${"A".repeat(64)}/head`,
      `/v1/rooms/${"a".repeat(63)}/head`,
      `/v1/rooms/${"a".repeat(64)}/events?afterSeq=-1`,
      `/v1/rooms/${"a".repeat(64)}/events?limit=0`,
      `/v1/rooms/${"a".repeat(64)}/events?limit=1001`,
      `/v1/rooms/${"a".repeat(64)}/events?afterSeq=1e3`,
      `/v1/rooms/${"a".repeat(64)}/events?limit=%20`,
    ])
      expect((await get(a, p)).status, p).toBe(400);
    const r = await get(a, `/v1/rooms/${"a".repeat(64)}/head`);
    expect(r.status).toBe(200);
    expect(await r.json()).toMatchObject({ known: false, seq: 0 });
  });

  // KNOWN GAP (reported to dev-3): the per-client rate limiter keeps one slot per client key and the app never calls `gc`, so
  // every distinct client address stays in memory for the life of the process. Public and unauthenticated: a spread of
  // addresses (one per IPv6 /64, or a botnet) grows it without limit.
  it.fails("the rate limiter forgets clients whose window has passed", async () => {
    const gc = vi.spyOn(Windows.prototype, "gc");
    const clock = new ManualClock(1_800_000_000);
    let n = 0;
    const a = app(clock, () => `198.51.100.${++n % 250}`);
    for (let i = 0; i < 30; i++) await get(a, `/v1/rooms/${"a".repeat(64)}/head`);
    clock.advance(3600);
    for (let i = 0; i < 30; i++) await get(a, `/v1/rooms/${"a".repeat(64)}/head`);
    expect(gc).toHaveBeenCalled();
    gc.mockRestore();
  });
});
