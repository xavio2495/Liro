import { MemoryOnce } from "@liro/service-kit";
import { pgliteSql } from "@liro/service-kit/pglite";
import { afterAll, describe, expect, it } from "vitest";
import type { IngestStatus } from "../src/ingest.js";
import { runJob } from "../src/job.js";
import { MirrorError, PgMirror } from "../src/mirror.js";
import { IndexerStore, type StoredEvent } from "../src/store.js";

const closers: (() => Promise<void> | void)[] = [];
afterAll(async () => {
  for (const c of closers) await c();
});
const ROOM = "a".repeat(64);
const ev = (seq: number): StoredEvent => ({
  roomId: ROOM,
  seq,
  block: 100 + seq,
  logIndex: 0,
  blockHash: "1".repeat(64),
  txHash: "2".repeat(64),
  topics: [`0x${"3".repeat(64)}`],
  data: "0x",
  head: seq.toString(16).padStart(64, "0"),
});

async function rig(lagFor: (pass: number) => number) {
  const sql = await pgliteSql();
  closers.push(() => sql.close());
  const store = new IndexerStore(":memory:");
  closers.push(() => store.close());
  const mirror = await PgMirror.open(sql, store);
  const once = new MemoryOnce();
  let passes = 0;
  let lastError: string | null = null;
  const logged: string[] = [];
  const status = (): IngestStatus => ({
    cursor: 100 + passes,
    latest: 100 + passes + lagFor(passes),
    lagBlocks: lagFor(passes),
    suspectRooms: [],
    lastError,
    verifyErrors: 0,
    getLogsErrors: 0,
  });
  const deps = (over: Partial<Parameters<typeof runJob>[0]> = {}) => ({
    once,
    mirror,
    store,
    pass: async () => {
      passes++;
      store.tx(() => {
        store.insert(ev(passes));
        store.setCursor(100 + passes, "9".repeat(64));
      });
    },
    status,
    audit: async () => {
      logged.push("audit");
    },
    seconds: 50,
    holder: "run-1",
    nowSeconds: () => 1_800_000_000,
    log: (e: string) => void logged.push(e),
    ...over,
  });
  return {
    sql,
    store,
    mirror,
    once,
    deps,
    logged,
    passes: () => passes,
    fail: (m: string) => (lastError = m),
  };
}

describe("one run of the indexer job", () => {
  it("passes until it is caught up, copying to Postgres after each, then records its status and frees the lock", async () => {
    const r = await rig((p) => Math.max(0, 3 - p));
    expect(await runJob(r.deps())).toBe(0);
    expect(r.passes()).toBe(3);
    expect((await r.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM events"))?.n).toBe(3);
    const j = await r.sql.get<{ v: string }>("SELECT v FROM meta WHERE k = 'job_status'");
    expect(JSON.parse(j?.v ?? "{}")).toMatchObject({ lagBlocks: 0, at: 1_800_000_000 });
    expect(r.logged).toContain("job_done");
    expect(await r.once.claim("indexer-job", 1_800_000_999, 1_800_000_000)).toBe(true); // the lock was let go
  });

  it("a run that starts while another holds the lock does nothing", async () => {
    const r = await rig(() => 0);
    await r.once.claim("indexer-job", 1_800_000_300, 1_800_000_000, "run-0");
    expect(await runJob(r.deps({ holder: "run-2" }))).toBe(0);
    expect(r.passes()).toBe(0);
    expect(r.logged).toEqual(["job_skipped"]);
    // and it did not free the other run's lock
    expect(await r.once.claim("indexer-job", 1_800_000_999, 1_800_000_001)).toBe(false);
  });

  it("stops catching up when its time is over, and the next run goes on from the stored cursor", async () => {
    const r = await rig(() => 5); // never caught up
    let t = 0;
    const code = await runJob(r.deps({ seconds: 10, nowMs: () => (t += 4000) }));
    expect(code).toBe(0);
    expect(r.passes()).toBeGreaterThan(0);
    expect(r.passes()).toBeLessThan(6);
    const copied = (await r.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM events"))?.n;
    expect(copied).toBe(r.passes());
  });

  it("a run that hits an ingestion error stops, still stores what it has, reports failure, and frees the lock", async () => {
    const r = await rig(() => 4);
    r.fail("rpc down");
    expect(await runJob(r.deps())).toBe(1);
    expect(r.passes()).toBe(1);
    expect((await r.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM events"))?.n).toBe(1);
    expect(await r.once.claim("indexer-job", 1_800_000_999, 1_800_000_000)).toBe(true);
  });

  it("a run that throws reports failure and frees only its own lock", async () => {
    const r = await rig(() => 0);
    const code = await runJob(
      r.deps({
        pass: async () => {
          throw new Error("boom");
        },
      }),
    );
    expect(code).toBe(1);
    expect(r.logged).toContain("job_error");
    expect(await r.once.claim("indexer-job", 1_800_000_999, 1_800_000_000)).toBe(true);
  });

  it("the stored-data audit runs at most every ten minutes", async () => {
    const r = await rig(() => 0);
    let now = 1_800_000_000;
    await runJob(r.deps({ nowSeconds: () => now }));
    now += 120;
    await runJob(r.deps({ nowSeconds: () => now }));
    now += 600;
    await runJob(r.deps({ nowSeconds: () => now }));
    expect(r.logged.filter((l) => l === "audit")).toHaveLength(2);
  });

  it("a copy that disagrees with this store fails the run loudly, with an alert, and frees the lock", async () => {
    const r = await rig(() => 0);
    const alerts: string[] = [];
    const code = await runJob(
      r.deps({
        mirror: {
          sync: async () => {
            throw new MirrorError("mirror_mismatch", "the stored event differs");
          },
        },
        alert: async (kind, message) => void alerts.push(`${kind}: ${message}`),
      }),
    );
    expect(code).toBe(1);
    expect(r.logged).toContain("mirror_mismatch");
    expect(alerts).toEqual(["mirror_mismatch: the stored event differs"]);
    expect(await r.once.claim("indexer-job", 1_800_000_999, 1_800_000_000)).toBe(true);
  });

  it("a run whose view is older than the copy writes nothing, says so, and reports failure", async () => {
    const r = await rig(() => 0);
    const code = await runJob(
      r.deps({ mirror: { sync: async () => ({ events: 0, stale: true as const }) } }),
    );
    expect(code).toBe(1);
    expect(r.logged).toContain("job_stale");
    expect(r.logged).not.toContain("job_done");
  });
});
