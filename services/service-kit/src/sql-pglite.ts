// A driver over PGlite (Postgres compiled to WebAssembly, in process): the tests run the real Postgres engine without a
// server. Not for production: `@electric-sql/pglite` is a dev dependency, imported only when this is called.
import { makeSql, type Sql, type SqlDriver } from "./sql.js";

type Q = {
  exec(text: string): Promise<{ rows: Record<string, unknown>[]; affectedRows?: number }[]>;
  query(
    text: string,
    params?: unknown[],
  ): Promise<{ rows: Record<string, unknown>[]; affectedRows?: number }>;
};
type Pg = Q & {
  transaction<R>(fn: (tx: Q) => Promise<R>): Promise<R>;
  close(): Promise<void>;
};

function wrap(db: Q, begin: SqlDriver["begin"], end: () => Promise<void>): SqlDriver {
  return {
    async exec(text, params) {
      // several statements (a migration) go through the simple protocol, which takes no parameters
      const r =
        params.length === 0 && text.includes(";")
          ? ((await db.exec(text)).at(-1) ?? { rows: [], affectedRows: 0 })
          : await db.query(text, params);
      return { rows: r.rows, count: r.affectedRows ?? r.rows.length };
    },
    begin,
    end,
  };
}

export async function pgliteSql(dataDir?: string, o: { schema?: string } = {}): Promise<Sql> {
  const { PGlite } = (await import("@electric-sql/pglite")) as unknown as {
    PGlite: new (dir?: string, o?: unknown) => Pg;
  };
  // int8 as a number, as the production driver does
  const db = new PGlite(dataDir, { parsers: { 20: (x: string) => Number(x) } });
  const nested = () => Promise.reject(new Error("transactions do not nest"));
  const driver = wrap(
    db,
    (fn) => db.transaction((tx) => fn(wrap(tx, nested, async () => {}))),
    () => db.close(),
  );
  if (o.schema) {
    if (!/^[a-z_][a-z0-9_]{0,40}$/.test(o.schema)) throw new Error("bad schema name");
    await db.exec(`CREATE SCHEMA IF NOT EXISTS ${o.schema}; SET search_path TO ${o.schema}`);
  }
  return makeSql(driver, o.schema);
}
