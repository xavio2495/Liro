// Where the gateway keeps its state: SQLite files by default, Postgres (with shared counters) when DATABASE_URL is set.
import { type Limiter, type Once, PgLimiter, PgOnce } from "@liro/service-kit";
import type { Config } from "./config.js";
import type { GatewayStore } from "./store.js";
import { PgStore } from "./store-pg.js";

export interface Backend {
  store?: GatewayStore;
  limiter?: Limiter;
  once?: Once;
}

export async function openBackend(config: Config): Promise<Backend> {
  if (!config.databaseUrl) return {};
  // imported only here: a SQLite-only deployment never loads the driver
  const { postgresSql } = await import("@liro/service-kit/postgres");
  const sql = postgresSql(config.databaseUrl, {
    max: 4,
    ...(config.databaseSchema ? { schema: config.databaseSchema } : {}),
  });
  return { store: await PgStore.open(sql), limiter: new PgLimiter(sql), once: new PgOnce(sql) };
}
