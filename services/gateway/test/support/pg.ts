// A real Postgres engine in process (PGlite) for the tests of everything that talks to Postgres.
import { pgliteSql } from "@liro/service-kit/pglite";
import type { GatewayStore } from "../../src/store.js";
import { PgStore } from "../../src/store-pg.js";

export async function pgStore() {
  const sql = await pgliteSql();
  const store = await PgStore.open(sql);
  return { sql, store, close: () => sql.close() };
}

/**
 * A store that opens Postgres on first use, so the (synchronous) test harness can take it: LIRO_TEST_STORE=pg runs the whole
 * suite against the Postgres store instead of SQLite. `close` closes the engine once opened.
 */
export function lazyPgStore(): GatewayStore {
  let opened: Promise<{ store: GatewayStore; close: () => Promise<void> }> | undefined;
  let busy = 0;
  const open = () => {
    opened ??= pgStore();
    return opened;
  };
  // A test may leave background work behind (the verifier, the outbox). On a real server its queries are still on the wire
  // when the test ends, so the engine is closed only once the store has been quiet for a moment (bounded: a few seconds).
  const closeWhenQuiet = async () => {
    for (let i = 0, quiet = 0; i < 300 && quiet < 5; i++) {
      await new Promise((r) => setTimeout(r, 10));
      quiet = busy === 0 ? quiet + 1 : 0;
    }
    await (await opened)?.close();
  };
  return new Proxy({} as GatewayStore, {
    get(_t, name) {
      if (name === "close") return () => void closeWhenQuiet();
      return async (...args: unknown[]) => {
        busy++;
        try {
          const o = await open();
          return await (o.store as unknown as Record<string, (...a: unknown[]) => unknown>)[
            name as string
          ]?.(...args);
        } finally {
          busy--;
        }
      };
    },
  });
}
