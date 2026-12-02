// A small Postgres layer shared by the services that must keep their state outside the instance (Cloud Run disks are
// ephemeral). One driver interface, two drivers (the `postgres` package for production, PGlite for tests), the same SQL.
// Statements are written with `?` placeholders and rewritten to `$1, $2, ...`: so a statement must not contain a `?` inside a
// string literal (none do; a test refuses it).

export type SqlRow = Record<string, unknown>;

/** What a driver must offer: run one statement, and run a function inside one transaction on one connection. */
export interface SqlDriver {
  exec(text: string, params: unknown[]): Promise<{ rows: SqlRow[]; count: number }>;
  begin<R>(fn: (tx: SqlDriver) => Promise<R>): Promise<R>;
  end(): Promise<void>;
}

export interface SqlRunner {
  /** All rows. */
  all<T = SqlRow>(text: string, params?: unknown[]): Promise<T[]>;
  /** The first row, or undefined. */
  get<T = SqlRow>(text: string, params?: unknown[]): Promise<T | undefined>;
  /** Runs a statement; returns the number of rows it changed. */
  run(text: string, params?: unknown[]): Promise<number>;
}

export interface Sql extends SqlRunner {
  /** The Postgres schema every statement runs in (its tables live there); undefined: the connection's default. */
  readonly schema?: string | undefined;
  /**
   * One transaction on one connection. Transactions take a database-wide advisory lock first, so a read-modify-write
   * (a counter, a "limit reached" check) behaves as it did with one writer: no two such transactions interleave, whichever
   * instance runs them. Keep them short.
   */
  tx<R>(fn: (t: SqlRunner) => Promise<R>): Promise<R>;
  close(): Promise<void>;
}

/**
 * `?` to `$n`, outside string literals only. A literal is walked as a literal ('' is an escaped quote), so a `?` between two
 * literals is a placeholder; a `?` really inside a literal is refused (it would be a placeholder the author did not mean).
 */
export function numberPlaceholders(text: string): string {
  let out = "";
  let n = 0;
  let i = 0;
  while (i < text.length) {
    const ch = text[i] as string;
    if (ch === "'") {
      let j = i + 1;
      for (;;) {
        if (j >= text.length) throw new Error("a statement has an unterminated string literal");
        const c = text[j];
        if (c === "'") {
          if (text[j + 1] === "'") {
            j += 2;
            continue;
          }
          break;
        }
        if (c === "?") throw new Error("a statement has a ? inside a string literal");
        j++;
      }
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (ch === "?") {
      out += `$${++n}`;
      i++;
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

/** The lock every transaction takes (any constant; it only has to be the same everywhere). */
const TX_LOCK = 7_411_960_202_612;

function runner(d: SqlDriver): SqlRunner {
  return {
    async all<T>(text: string, params: unknown[] = []) {
      return (await d.exec(numberPlaceholders(text), params)).rows as T[];
    },
    async get<T>(text: string, params: unknown[] = []) {
      return (await d.exec(numberPlaceholders(text), params)).rows[0] as T | undefined;
    },
    async run(text: string, params: unknown[] = []) {
      return (await d.exec(numberPlaceholders(text), params)).count;
    },
  };
}

const SCHEMA_RE = /^[a-z_][a-z0-9_]{0,40}$/;

export function makeSql(driver: SqlDriver, schema?: string): Sql {
  if (schema !== undefined && !SCHEMA_RE.test(schema))
    throw new Error("a schema name is lower-case letters, digits and underscores");
  return {
    schema,
    ...runner(driver),
    tx: (fn) =>
      driver.begin(async (t) => {
        await t.exec("SELECT pg_advisory_xact_lock($1)", [TX_LOCK]);
        return fn(runner(t));
      }),
    close: () => driver.end(),
  };
}

/**
 * Applies the migrations not applied yet, in order, in one transaction. Two instances starting together are serialised
 * by the transaction lock, so a migration never runs twice. A migration may hold several statements.
 */
export async function migrate(sql: Sql, name: string, migrations: string[]): Promise<void> {
  await sql.tx(async (t) => {
    // two services can share one database, each in a schema of its own (search_path is set on the connection)
    if (sql.schema) await t.run(`CREATE SCHEMA IF NOT EXISTS ${sql.schema}`);
    await t.run(
      "CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY, version BIGINT NOT NULL)",
    );
    const row = await t.get<{ version: number }>(
      "SELECT version FROM schema_migrations WHERE name = ?",
      [name],
    );
    for (let v = row?.version ?? 0; v < migrations.length; v++) {
      await t.run(migrations[v] as string);
      await t.run(
        "INSERT INTO schema_migrations(name, version) VALUES(?, ?) ON CONFLICT(name) DO UPDATE SET version = excluded.version",
        [name, v + 1],
      );
    }
  });
}
