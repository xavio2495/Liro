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

/** Probes of the Postgres mirror (dev-tester). */
describe("two jobs and a copy", () => {
  const cursorIn = async (sql: Awaited<ReturnType<typeof open>>) =>
    JSON.parse(
      (
        (await sql.get<{ v: string }>("SELECT v FROM meta WHERE k = ?", ["cursor"])) as {
          v: string;
        }
      ).v,
    ) as { block: number };

  // MIR-1: the job lock keeps two jobs from running together, but a job whose lock ran out (a slow pass) can still finish AFTER
  // a newer one. Its copy writes the small tables whole, so the cursor (and the rooms' sequence and head) go BACK to what the
  // older job saw, while the events of the newer job stay. The next reader restores a cursor that is behind its events.
  it.fails("a copy made from an older view does not move the stored cursor back", async () => {
    const sql = await open();
    const newer = new IndexerStore(":memory:");
    const older = new IndexerStore(":memory:");
    closers.push(
      () => newer.close(),
      () => older.close(),
    );
    fill(newer, 40);
    fill(older, 20);
    await (await PgMirror.open(sql, newer)).sync();
    expect((await cursorIn(sql)).block).toBe(140);
    await (await PgMirror.open(sql, older)).sync();
    expect((await cursorIn(sql)).block).toBe(140);
  });

  // MIR-2: an event the copy already holds is never compared with the one the local store has at that position (ON CONFLICT
  // DO NOTHING). If the two differ (a store that was rebuilt after a rewind, another chain, a damaged copy) nothing says so.
  it.fails("an event that differs from the copy's at the same position is refused, not ignored", async () => {
    const sql = await open();
    const first = new IndexerStore(":memory:");
    const other = new IndexerStore(":memory:");
    closers.push(
      () => first.close(),
      () => other.close(),
    );
    fill(first, 10);
    await (await PgMirror.open(sql, first)).sync();
    other.tx(() => {
      other.insert({ ...ev(ROOM_A, 11, 150, 0), blockHash: hx("7"), data: "0xff" });
      other.setCursor(150, hx("9"));
    });
    const m = await PgMirror.open(sql, other);
    // the same position (block 150, index 0) with other content, after the copy's own newest (block 110)
    await sql.run(
      "INSERT INTO events(room, seq, block, log_index, block_hash, tx_hash, topics, data, head) VALUES(?,?,?,?,?,?,?,?,?)",
      [ROOM_A, 11, 150, 0, hx("1"), hx("2"), "[]", "0x00", hx("a")],
    );
    await expect(m.sync()).rejects.toBeDefined();
  });

  it("a suspect room stays suspect through a copy and a restore, and clears when the job clears it", async () => {
    const sql = await open();
    const a = new IndexerStore(":memory:");
    closers.push(() => a.close());
    fill(a, 10);
    a.markSuspect(ROOM_A, true);
    const mirror = await PgMirror.open(sql, a);
    await mirror.sync();
    const b = new IndexerStore(":memory:");
    closers.push(() => b.close());
    await (await PgMirror.open(sql, b)).pull();
    expect(b.room(ROOM_A)?.suspect).toBe(true);
    a.markSuspect(ROOM_A, false);
    await mirror.sync();
    await (await PgMirror.open(sql, b)).pull();
    expect(b.room(ROOM_A)?.suspect).toBe(false);
  });

  it("a restore from a database holding events the local store already has adds nothing and stays consistent", async () => {
    const sql = await open();
    const a = new IndexerStore(":memory:");
    closers.push(() => a.close());
    fill(a, 12);
    const mirror = await PgMirror.open(sql, a);
    await mirror.sync();
    expect(await mirror.pull()).toBe(0);
    expect((await mirror.sync()).events).toBe(0);
  });
});
