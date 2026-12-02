// The database URL a Cloud Run deployment writes (a unix socket) reaches the driver, and no error ever carries a password.
// The last block runs against a real server when LIRO_PG_SOCKET_URL names one in the same shape.
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import { postgresSql, socketTarget } from "../src/sql-postgres.js";

const PW = "0123456789abcdef0123456789abcdef01234567";
const deployUrl = (dir: string) => `postgres://gateway:${PW}@/liro_gateway?host=${dir}`;
const clean: (() => void)[] = [];
afterEach(() => {
  for (const f of clean.splice(0)) f();
});

describe("the socket form of a database URL", () => {
  it("is read the way the deployment writes it", () => {
    expect(socketTarget(deployUrl("/cloudsql/my-project:europe-west1:liro-pg"))).toEqual({
      path: "/cloudsql/my-project:europe-west1:liro-pg/.s.PGSQL.5432",
      database: "liro_gateway",
      username: "gateway",
      password: PW,
    });
    expect(socketTarget("postgres://u:p%40ss@localhost/d?host=/s/&port=6000")).toEqual({
      path: "/s/.s.PGSQL.6000",
      database: "d",
      username: "u",
      password: "p@ss",
    });
  });

  it("leaves a network URL to the driver", () => {
    expect(socketTarget("postgres://u:p@db.example:5432/d?sslmode=require")).toBeNull();
    expect(socketTarget("postgres://u:p@db.example/d")).toBeNull();
  });

  it("refuses what it would otherwise drop silently", () => {
    expect(() => socketTarget("postgres://u:p@db.example/d?host=/s")).toThrow(/no other server/);
    expect(() => socketTarget("postgres://u:p@/d?host=/s&sslmode=require")).toThrow(/sslmode/);
    expect(() => socketTarget("postgres://@/d?host=/s")).toThrow(/user and a database/);
  });

  it("connects to the socket file, as that user, to that database, and sends no `host` setting to the server", async () => {
    const root = mkdtempSync(join(tmpdir(), "liro-sock-"));
    const dir = join(root, "my-project:europe-west1:liro-pg");
    mkdirSync(dir);
    let startup: Record<string, string> | undefined;
    const server = createServer((c) => {
      c.once("data", (b) => {
        const parts = b.subarray(8).toString("utf8").split("\0").filter(Boolean);
        startup = {};
        for (let i = 0; i + 1 < parts.length; i += 2)
          startup[parts[i] as string] = parts[i + 1] as string;
        // refuse the login as a server would (ErrorResponse), so the driver gives up at once
        const fields = Buffer.from("SFATAL\0C28P01\0Mpassword authentication failed\0\0");
        const head = Buffer.alloc(5);
        head.write("E");
        head.writeInt32BE(fields.length + 4, 1);
        c.end(Buffer.concat([head, fields]));
      });
    });
    await new Promise<void>((r) => server.listen(join(dir, ".s.PGSQL.5432"), r));
    clean.push(() => {
      server.close();
      rmSync(root, { recursive: true, force: true });
    });
    const sql = postgresSql(deployUrl(dir), { max: 1 });
    const error = await sql.all("SELECT 1").then(
      () => null,
      (e: unknown) => e,
    );
    await sql.close();
    expect(startup).toMatchObject({ user: "gateway", database: "liro_gateway" });
    expect(startup).not.toHaveProperty("host");
    expect(error).not.toBeNull();
    expect(inspect(error, { depth: 5 })).not.toContain(PW);
  });
});

describe("a database error never carries the password", () => {
  const bad = [
    `postgres://gateway:${PW}@/liro_gateway`, // credentials without a host: the driver's parse fails
    `postgres://gateway:${PW}@[nonsense/liro_gateway`,
    `postgres://gateway:${PW}@db.example:99999999/liro_gateway`,
    `postgres://gateway:${PW}@other.example/d?host=/s`,
  ];
  it.each(bad)("when the connection cannot even be set up (%#)", (url) => {
    let thrown: unknown;
    try {
      postgresSql(url);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(Error);
    const printed = inspect(thrown, { depth: 5 });
    expect(printed).not.toContain(PW);
    expect(printed).not.toContain("postgres://");
  });
});

describe.skipIf(!process.env.LIRO_PG_SOCKET_URL)("a real server over its unix socket", () => {
  it("answers queries and transactions", async () => {
    const sql = postgresSql(process.env.LIRO_PG_SOCKET_URL as string, { max: 2, schema: "sock_t" });
    try {
      await sql.run("CREATE SCHEMA IF NOT EXISTS sock_t");
      await sql.run("CREATE TABLE IF NOT EXISTS n(v BIGINT NOT NULL)");
      await sql.tx(async (t) => {
        await t.run("INSERT INTO n(v) VALUES(?)", [7]);
      });
      expect((await sql.get("SELECT SUM(v)::bigint AS s FROM n"))?.s).toBeGreaterThanOrEqual(7);
      expect(await sql.get("SELECT current_user AS u, current_database() AS d")).toEqual({
        u: "gateway",
        d: "liro_gateway",
      });
    } finally {
      await sql.run("DROP SCHEMA sock_t CASCADE");
      await sql.close();
    }
  });
});
