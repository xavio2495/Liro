import { describe, expect, it } from "vitest";
import { migrate } from "../src/sql.js";
import { pgliteSql } from "../src/sql-pglite.js";
import { MemoryLimiter, MemoryOnce, PgLimiter, PgOnce, STATE_MIGRATION } from "../src/state.js";

// The Postgres versions of the counters and single-use marks must behave like the memory versions (dev-tester): the same random
// sequence of calls gives the same answers. The memory ones are what the unit tests of everything else were written against.
let seed = 20261202;
const rnd = (n: number) => {
  seed = (seed * 1_103_515_245 + 12_345) & 0x7fffffff;
  return seed % n;
};

async function open() {
  const sql = await pgliteSql();
  await migrate(sql, "state", [STATE_MIGRATION]);
  return sql;
}

describe("the Postgres limiter and the memory limiter", () => {
  it("answer the same for 3,000 random waits and adds across keys, windows and clocks", async () => {
    const sql = await open();
    const pg = new PgLimiter(sql);
    const mem = new MemoryLimiter();
    let now = 1_800_000_000;
    for (let i = 0; i < 3000; i++) {
      now += rnd(40);
      // a key is always used with one window length, as every limiter key in the services is
      const slot = rnd(3);
      const key = `k${slot}`;
      const window = [10, 60, 3600][slot] as number;
      const limit = 1 + rnd(8);
      const amount = 1 + rnd(Math.min(3, limit)); // an amount above the limit can never pass: the retry hint differs, the refusal does not
      const a = await mem.wait(key, amount, window, limit, now);
      const b = await pg.wait(key, amount, window, limit, now);
      expect(b, `step ${i}: wait ${key} ${amount}/${limit} in ${window}s`).toBe(a);
      // as every caller does: an add follows a wait that let the request through, and nothing follows a refusal (the memory
      // `wait` also starts a window that nothing was added to; the Postgres one does not: not a difference a caller can see)
      if (a === 0) {
        await mem.add(key, amount, window, now);
        await pg.add(key, amount, window, now);
      }
    }
    await sql.close();
  });

  it("gc removes only windows that are over", async () => {
    const sql = await open();
    const pg = new PgLimiter(sql);
    await pg.add("old", 1, 60, 1000);
    await pg.add("new", 1, 60, 1090);
    await pg.gc(1100, 60);
    expect(await pg.wait("old", 1, 60, 1, 1100)).toBe(0); // gone: a fresh window
    expect(await pg.wait("new", 1, 60, 1, 1100)).toBeGreaterThan(0); // still counted
    await sql.close();
  });
});

describe("the Postgres single-use marks and the memory ones", () => {
  it("answer the same for 3,000 random claims and releases, with and without holders", async () => {
    const sql = await open();
    const pg = new PgOnce(sql);
    const mem = new MemoryOnce();
    let now = 1_800_000_000;
    for (let i = 0; i < 3000; i++) {
      now += rnd(30);
      const key = `m${rnd(3)}`;
      const holder = rnd(4) === 0 ? undefined : `h${rnd(3)}`;
      if (rnd(3) > 0) {
        const until = now + 1 + rnd(60);
        const a = await mem.claim(key, until, now, holder);
        const b = await pg.claim(key, until, now, holder);
        expect(b, `step ${i}: claim ${key} by ${holder}`).toBe(a);
      } else {
        await mem.release(key, holder);
        await pg.release(key, holder);
      }
    }
    await sql.close();
  });

  it("twenty claims at once of one mark: exactly one wins", async () => {
    const sql = await open();
    const pg = new PgOnce(sql);
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) => pg.claim("tick", 1_800_000_060, 1_800_000_000, `t${i}`)),
    );
    expect(results.filter(Boolean)).toHaveLength(1);
    await sql.close();
  });

  it("a claim whose time ran out is taken over, and the old holder's release no longer frees it", async () => {
    const sql = await open();
    const pg = new PgOnce(sql);
    expect(await pg.claim("k", 100, 10, "a")).toBe(true);
    expect(await pg.claim("k", 300, 150, "b")).toBe(true);
    await pg.release("k", "a");
    expect(await pg.claim("k", 400, 160, "c")).toBe(false);
    await sql.close();
  });
});

describe("migrations", () => {
  it("run once however many instances start together, and a later version only adds", async () => {
    const sql = await pgliteSql();
    await Promise.all(
      Array.from({ length: 5 }, () =>
        migrate(sql, "svc", ["CREATE TABLE t1(id INT)", "ALTER TABLE t1 ADD COLUMN n INT"]),
      ),
    );
    expect(await sql.get("SELECT version FROM schema_migrations WHERE name = ?", ["svc"])).toEqual({
      version: 2,
    });
    await migrate(sql, "svc", [
      "CREATE TABLE t1(id INT)",
      "ALTER TABLE t1 ADD COLUMN n INT",
      "CREATE TABLE t2(id INT)",
    ]);
    expect(
      await sql.all(
        "SELECT table_name FROM information_schema.tables WHERE table_name IN ('t1','t2') ORDER BY 1",
      ),
    ).toHaveLength(2);
    await sql.close();
  });

  it("a migration that fails leaves nothing half applied", async () => {
    const sql = await pgliteSql();
    await expect(
      migrate(sql, "bad", ["CREATE TABLE ok1(id INT)", "CREATE TABLE ok1(id INT)"]),
    ).rejects.toThrow();
    expect(
      await sql.all("SELECT table_name FROM information_schema.tables WHERE table_name = 'ok1'"),
    ).toHaveLength(0);
    await sql.close();
  });
});
