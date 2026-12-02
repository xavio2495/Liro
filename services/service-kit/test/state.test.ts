// The same behaviour from the in-memory and the Postgres versions of the counters and single-use marks.
import { afterAll, describe, expect, it } from "vitest";
import { migrate, type Sql } from "../src/sql.js";
import { pgliteSql } from "../src/sql-pglite.js";
import {
  type Limiter,
  MemoryLimiter,
  MemoryOnce,
  type Once,
  PgLimiter,
  PgOnce,
  STATE_MIGRATION,
} from "../src/state.js";

const closers: (() => Promise<void>)[] = [];
afterAll(async () => {
  for (const c of closers) await c();
});

async function pg(): Promise<{ sql: Sql; limiter: Limiter; once: Once }> {
  const sql = await pgliteSql();
  closers.push(() => sql.close());
  await migrate(sql, "state-test", [STATE_MIGRATION]);
  return { sql, limiter: new PgLimiter(sql), once: new PgOnce(sql) };
}

const kinds: [string, () => Promise<{ limiter: Limiter; once: Once }>][] = [
  ["memory", async () => ({ limiter: new MemoryLimiter(), once: new MemoryOnce() })],
  ["postgres", pg],
];

for (const [name, make] of kinds) {
  describe(`limiter (${name})`, () => {
    it("counts inside a window, says how long to wait, and starts again when the window is over", async () => {
      const { limiter: l } = await make();
      expect(await l.wait("k", 1, 60, 3, 1000)).toBe(0);
      for (let i = 0; i < 3; i++) await l.add("k", 1, 60, 1000 + i);
      expect(await l.wait("k", 1, 60, 3, 1010)).toBe(50); // the window opened at 1000: 1060 - 1010
      expect(await l.wait("other", 1, 60, 3, 1010)).toBe(0); // keys do not mix
      expect(await l.wait("k", 1, 60, 3, 1060)).toBe(0); // a new window
      await l.add("k", 2, 60, 1060);
      expect(await l.wait("k", 2, 60, 3, 1061)).toBe(59); // the new window holds 2 already
    });

    it("an amount larger than the limit never passes, even in an empty window, and is not left behind as a count", async () => {
      const { limiter: l } = await make();
      expect(await l.wait("big", 10, 60, 5, 1000)).toBe(60);
      expect(await l.wait("big", 5, 60, 5, 1000)).toBe(0);
    });

    it("forgets windows that are over", async () => {
      const { limiter: l } = await make();
      await l.add("old", 1, 60, 1000);
      await l.gc(5000, 3600);
      expect(await l.wait("old", 3, 60, 3, 1001)).toBe(0); // gone: a fresh window holds 3
    });
  });

  describe(`single-use marks (${name})`, () => {
    it("a mark is taken once until its time runs out", async () => {
      const { once: o } = await make();
      expect(await o.claim("a", 2000, 1000)).toBe(true);
      expect(await o.claim("a", 3000, 1500)).toBe(false);
      expect(await o.claim("b", 2000, 1500)).toBe(true);
      expect(await o.claim("a", 4000, 2000)).toBe(true); // its time ran out
    });

    it("a released mark can be taken again; a holder frees only its own mark", async () => {
      const { once: o } = await make();
      expect(await o.claim("t", 2000, 1000, "first")).toBe(true);
      await o.release("t", "someone-else");
      expect(await o.claim("t", 2000, 1001, "x")).toBe(false); // still held by `first`
      expect(await o.claim("t", 3000, 2001, "second")).toBe(true); // first overran; second took over
      await o.release("t", "first"); // the overrun run finishes late: it must not free second's mark
      expect(await o.claim("t", 4000, 2002, "third")).toBe(false);
      await o.release("t", "second");
      expect(await o.claim("t", 4000, 2003, "third")).toBe(true);
      await o.release("t"); // no holder: freed whoever holds it
      expect(await o.claim("t", 5000, 2004)).toBe(true);
    });

    it("forgets marks whose time has run out", async () => {
      const { once: o } = await make();
      await o.claim("g", 1500, 1000);
      await o.gc(1600);
      expect(await o.claim("g", 3000, 1000)).toBe(true); // gone, so free even at an earlier `now`
    });
  });
}

describe("postgres only", () => {
  it("many requests racing for one mark: exactly one gets it", async () => {
    const { once } = await pg();
    const got = await Promise.all(Array.from({ length: 12 }, () => once.claim("race", 9999, 1000)));
    expect(got.filter(Boolean)).toHaveLength(1);
  });

  it("many requests adding to one window: no count is lost", async () => {
    const { limiter } = await pg();
    await Promise.all(Array.from({ length: 20 }, () => limiter.add("c", 1, 60, 1000)));
    expect(await limiter.wait("c", 1, 60, 20, 1001)).toBe(59);
    expect(await limiter.wait("c", 1, 60, 21, 1001)).toBe(0);
  });

  it("migrate applies each migration once, in order, and a failing one leaves nothing behind", async () => {
    const sql = await pgliteSql();
    closers.push(() => sql.close());
    await migrate(sql, "m", ["CREATE TABLE a(x INTEGER);"]);
    await migrate(sql, "m", ["CREATE TABLE a(x INTEGER);", "CREATE TABLE b(y INTEGER);"]); // the first is not run again
    expect(await sql.get("SELECT to_regclass('public.b') AS t")).toEqual({ t: "b" });
    await expect(
      migrate(sql, "m", [
        "CREATE TABLE a(x INTEGER);",
        "CREATE TABLE b(y INTEGER);",
        "CREATE TABLE c(z INTEGER); SELECT nope FROM missing;",
      ]),
    ).rejects.toThrow();
    expect(await sql.get("SELECT to_regclass('public.c') AS t")).toEqual({ t: null });
    expect(await sql.get("SELECT version FROM schema_migrations WHERE name = ?", ["m"])).toEqual({
      version: 2,
    });
  });

  it("a transaction that throws changes nothing, and transactions do not interleave", async () => {
    const sql = await pgliteSql();
    closers.push(() => sql.close());
    await sql.run("CREATE TABLE ctr(n BIGINT NOT NULL)");
    await sql.run("INSERT INTO ctr VALUES(0)");
    await expect(
      sql.tx(async (t) => {
        await t.run("UPDATE ctr SET n = 99");
        throw new Error("boom");
      }),
    ).rejects.toThrow("boom");
    expect(await sql.get("SELECT n FROM ctr")).toEqual({ n: 0 });
    // read-modify-write from many callers
    await Promise.all(
      Array.from({ length: 15 }, () =>
        sql.tx(async (t) => {
          const r = await t.get<{ n: number }>("SELECT n FROM ctr");
          await new Promise((res) => setTimeout(res, 1));
          await t.run("UPDATE ctr SET n = ?", [(r?.n ?? 0) + 1]);
        }),
      ),
    );
    expect(await sql.get("SELECT n FROM ctr")).toEqual({ n: 15 });
  });
});

describe("two services in one database, each in a schema of its own", () => {
  it("the same table name in two schemas does not collide, and each sees only its own", async () => {
    const a = await pgliteSql(undefined, { schema: "svc_a" });
    closers.push(() => a.close());
    await migrate(a, "x", ["CREATE TABLE docs(id TEXT)"]);
    await a.run("INSERT INTO docs VALUES('a')");
    expect(await a.all("SELECT id FROM docs")).toEqual([{ id: "a" }]);
    expect(a.schema).toBe("svc_a");
    // the same engine, a second schema: a second connection of the same database
    await a.run("CREATE SCHEMA IF NOT EXISTS svc_b");
    await a.run("SET search_path TO svc_b");
    await migrate(a, "x", ["CREATE TABLE docs(id TEXT)"]); // would be "already exists" in one schema
    expect(await a.all("SELECT id FROM docs")).toEqual([]);
  });

  it("refuses a schema name that is not plain", async () => {
    await expect(pgliteSql(undefined, { schema: 'x"; drop' })).rejects.toThrow();
  });
});
