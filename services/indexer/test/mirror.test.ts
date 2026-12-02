import { pgliteSql } from "@liro/service-kit/pglite";
import { afterAll, describe, expect, it } from "vitest";
import { MIRROR_MIGRATIONS, PgMirror } from "../src/mirror.js";
import { IndexerStore, type KeyStatusEvent, type StoredEvent } from "../src/store.js";

const closers: (() => Promise<void> | void)[] = [];
afterAll(async () => {
  for (const c of closers) await c();
});

const ROOM_A = "a".repeat(64);
const ROOM_B = "b".repeat(64);
const hx = (c: string) => c.repeat(64);

function ev(room: string, seq: number, block: number, logIndex: number): StoredEvent {
  return {
    roomId: room,
    seq,
    block,
    logIndex,
    blockHash: hx("1"),
    txHash: hx("2"),
    topics: [`0x${hx("3")}`, `0x${room}`],
    data: "0x00",
    head: seq.toString(16).padStart(64, "0"),
  };
}
const ks = (
  block: number,
  logIndex: number,
  kind: "raised" | "rotation",
  account: string,
): KeyStatusEvent => ({
  block,
  logIndex,
  blockHash: hx("1"),
  txHash: hx("2"),
  kind,
  account,
  ...(kind === "raised" ? { t: 1_800_000_000 } : { fingerprint: hx("f"), certHash: hx("c") }),
  topics: [`0x${hx("4")}`],
  data: "0x",
});

/** Everything a reader of the store can see, as plain data. */
function view(s: IndexerStore) {
  return {
    cursor: s.cursor(),
    rooms: s.rooms().sort((a, b) => a.roomId.localeCompare(b.roomId)),
    eventsA: s.events(ROOM_A, 0, 1000),
    eventsB: s.events(ROOM_B, 0, 1000),
    last: s.lastPosition(),
    docs: s.allDocs().sort((a, b) => a.doc.localeCompare(b.doc)),
    proposals: s.proposals().sort((a, b) => a.id.localeCompare(b.id)),
    ks: s.ksAfterPosition(-1, -1, 1000),
    meta: s.allMeta().sort((a, b) => a.k.localeCompare(b.k)),
  };
}

function fill(s: IndexerStore, upto: number): void {
  s.tx(() => {
    for (let i = 1; i <= upto; i++) {
      s.insert(ev(ROOM_A, i, 100 + i, 0));
      if (i % 2 === 0) s.insert(ev(ROOM_B, i / 2, 100 + i, 1));
    }
    s.saveDoc(hx("d"), ROOM_A);
    s.saveProposal(hx("e"), ROOM_B);
    s.setCursor(100 + upto, hx("9"));
  });
  s.ksInsert(ks(90, 0, "raised", "c".repeat(40)));
  s.ksInsert(ks(95, 2, "rotation", "c".repeat(40)));
  s.setMeta("watch_pos", JSON.stringify({ block: 100 + upto, logIndex: 0 }));
}

async function open() {
  const sql = await pgliteSql();
  closers.push(() => sql.close());
  return sql;
}

describe("the indexer's copy in Postgres", () => {
  it("a store restored from Postgres is the store that was copied", async () => {
    const sql = await open();
    const a = new IndexerStore(":memory:");
    closers.push(() => a.close());
    fill(a, 40);
    a.markSuspect(ROOM_B, true);
    const mirror = await PgMirror.open(sql, a);
    expect((await mirror.sync()).events).toBe(60);

    const b = new IndexerStore(":memory:");
    closers.push(() => b.close());
    const restored = await (await PgMirror.open(sql, b)).pull();
    expect(restored).toBe(60);
    expect(view(b)).toEqual(view(a));
    expect(b.room(ROOM_B)?.suspect).toBe(true);
    expect(b.room(ROOM_A)?.suspect).toBe(false);
  });

  it("a second copy adds only what is new, and a second restore adds nothing", async () => {
    const sql = await open();
    const a = new IndexerStore(":memory:");
    closers.push(() => a.close());
    fill(a, 10);
    const m = await PgMirror.open(sql, a);
    expect((await m.sync()).events).toBe(15);
    expect((await m.sync()).events).toBe(0);
    a.tx(() => {
      a.insert(ev(ROOM_A, 11, 200, 0));
      a.setCursor(200, hx("8"));
    });
    expect((await m.sync()).events).toBe(1);
    expect((await sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM events"))?.n).toBe(16);

    const b = new IndexerStore(":memory:");
    closers.push(() => b.close());
    const mb = await PgMirror.open(sql, b);
    expect(await mb.pull()).toBe(16);
    expect(await mb.pull()).toBe(0);
    expect(view(b)).toEqual(view(a));
  });

  it("a reader that follows picks up what the job adds, and the cursor comes with it", async () => {
    const sql = await open();
    const job = new IndexerStore(":memory:");
    closers.push(() => job.close());
    fill(job, 6);
    const mj = await PgMirror.open(sql, job);
    await mj.sync();

    const api = new IndexerStore(":memory:");
    closers.push(() => api.close());
    const ma = await PgMirror.open(sql, api);
    await ma.pull();
    expect(api.cursor()?.block).toBe(106);

    job.tx(() => {
      job.insert(ev(ROOM_A, 7, 107, 0));
      job.setCursor(107, hx("7"));
    });
    job.markSuspect(ROOM_A, true);
    await mj.sync();
    expect(await ma.pull()).toBe(1);
    expect(api.cursor()?.block).toBe(107);
    expect(api.room(ROOM_A)?.seq).toBe(7);
    expect(api.room(ROOM_A)?.suspect).toBe(true);
    job.markSuspect(ROOM_A, false);
    await mj.sync();
    await ma.pull();
    expect(api.room(ROOM_A)?.suspect).toBe(false);
  });

  it("an empty database restores nothing and a first run starts from nothing", async () => {
    const sql = await open();
    const s = new IndexerStore(":memory:");
    closers.push(() => s.close());
    const m = await PgMirror.open(sql, s);
    expect(await m.pull()).toBe(0);
    expect(s.cursor()).toBeNull();
    expect(s.rooms()).toEqual([]);
  });

  it("the schema is applied once however often the mirror is opened", async () => {
    const sql = await open();
    const s = new IndexerStore(":memory:");
    closers.push(() => s.close());
    await PgMirror.open(sql, s);
    await PgMirror.open(sql, s);
    expect(await sql.get("SELECT version FROM schema_migrations WHERE name = 'indexer'")).toEqual({
      version: MIRROR_MIGRATIONS.length,
    });
  });
});
