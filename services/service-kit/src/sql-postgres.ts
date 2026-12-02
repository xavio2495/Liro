// The production driver: the `postgres` package (no dependencies of its own). The Cloud SQL connection on Cloud Run is a
// unix socket: DATABASE_URL = postgres://user:password@/dbname?host=/cloudsql/PROJECT:REGION:INSTANCE
import postgres from "postgres";
import { makeSql, type Sql, type SqlDriver } from "./sql.js";

export interface PostgresOptions {
  /** Connections in the pool. A small service needs few: Cloud SQL's smallest tier allows about 25 in all. */
  max?: number;
  /** Keep this service's tables in a schema of its own (so two services can share one database). */
  schema?: string;
}

type Conn = postgres.Sql | postgres.TransactionSql;

function wrap(sql: Conn, end: () => Promise<void>): SqlDriver {
  return {
    async exec(text, params) {
      // biome-ignore lint/suspicious/noExplicitAny: the driver types parameters narrowly; ours are plain values
      const rows = await sql.unsafe(text, params.length > 0 ? (params as any[]) : undefined);
      return {
        rows: rows as unknown as Record<string, unknown>[],
        count: rows.count ?? rows.length,
      };
    },
    begin: (fn) =>
      // biome-ignore lint/suspicious/noExplicitAny: `begin` types its result through a union
      (sql as postgres.Sql).begin((tx) => fn(wrap(tx, async () => {}))) as Promise<any>,
    end,
  };
}

export function postgresSql(url: string, o: PostgresOptions = {}): Sql {
  const client = postgres(url, {
    max: o.max ?? 5,
    idle_timeout: 30,
    connect_timeout: 15,
    onnotice: () => {},
    ...(o.schema ? { connection: { search_path: o.schema } } : {}),
    // 64-bit integers come back as numbers (every value stored is far below 2^53); JSON stays text, the services keep their own
    types: {
      bigint: {
        to: 20,
        from: [20],
        parse: (x: string) => Number(x),
        serialize: (x: number) => String(x),
      },
    },
  });
  return makeSql(
    wrap(client, () => client.end({ timeout: 5 })),
    o.schema,
  );
}
