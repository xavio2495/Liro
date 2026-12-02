// The production driver: the `postgres` package (no dependencies of its own). The Cloud SQL connection on Cloud Run is a
// unix socket: DATABASE_URL = postgres://user:password@/dbname?host=/cloudsql/PROJECT:REGION:INSTANCE
// The driver cannot read that form (a URL with credentials needs a host, and it ignores `?host=`), so it is taken apart
// here and handed over as options. A database error must never carry the URL or the password: logs are not secret.
import postgres from "postgres";
import { makeSql, type Sql, type SqlDriver } from "./sql.js";

export interface PostgresOptions {
  /** Connections in the pool. A small service needs few: Cloud SQL's smallest tier allows about 25 in all. */
  max?: number;
  /** Keep this service's tables in a schema of its own (so two services can share one database). */
  schema?: string;
}

export interface SocketTarget {
  /** The socket file: `<directory>/.s.PGSQL.<port>`. */
  path: string;
  database: string;
  username: string;
  password: string;
}

const URL_SHAPE = /^postgres(?:ql)?:\/\/([^/?#]*)\/([^?#]*)\?([^#]*)$/;

/** The unix-socket form of a database URL (`?host=/directory`), or null when the URL names a server over the network. */
export function socketTarget(url: string): SocketTarget | null {
  const m = URL_SHAPE.exec(url);
  if (!m) return null;
  const [, authority = "", name = "", query = ""] = m;
  const q = new URLSearchParams(query);
  const dir = q.get("host");
  if (!dir?.startsWith("/")) return null;
  const at = authority.lastIndexOf("@");
  const server = authority.slice(at + 1);
  if (server !== "" && server !== "localhost")
    throw new Error("a database URL with a socket directory (?host=/...) names no other server");
  for (const [k, v] of q)
    if (k !== "host" && k !== "port" && !(k === "sslmode" && v === "disable"))
      throw new Error(`a socket database URL takes host, port and sslmode=disable, not "${k}"`);
  const port = q.get("port") ?? "5432";
  if (!/^[0-9]{1,5}$/.test(port)) throw new Error("the database port is not a number");
  const user = at < 0 ? "" : authority.slice(0, at);
  const colon = user.indexOf(":");
  const username = decodeURIComponent(colon < 0 ? user : user.slice(0, colon));
  const password = colon < 0 ? "" : decodeURIComponent(user.slice(colon + 1));
  const database = decodeURIComponent(name);
  if (!username || !database) throw new Error("a socket database URL needs a user and a database");
  return { path: `${dir.replace(/\/+$/, "")}/.s.PGSQL.${port}`, database, username, password };
}

/** The parts of a URL that must never be printed. */
function secretsOf(url: string): string[] {
  const authority = /^[a-z]+:\/\/([^/?#]*)/i.exec(url)?.[1] ?? "";
  const user = authority.slice(0, Math.max(0, authority.lastIndexOf("@")));
  const colon = user.indexOf(":");
  const raw = colon < 0 ? "" : user.slice(colon + 1);
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    /* keep the raw form */
  }
  return [url, raw, decoded].filter((s) => s.length >= 3);
}

/** A new error with the same words, minus the URL and the password, and WITHOUT the original's other fields (Node prints them). */
function withoutSecrets(what: string, e: unknown, secrets: string[]): Error {
  let text = e instanceof Error ? e.message : String(e);
  for (const s of secrets) text = text.split(s).join("[removed]");
  const out = new Error(`${what}: ${text}`);
  const code = (e as { code?: unknown } | null)?.code;
  if (typeof code === "string") (out as Error & { code?: string }).code = code;
  return out;
}

const leaks = (e: unknown, secrets: string[]): boolean => {
  const seen =
    e instanceof Error
      ? [e.message, e.stack ?? "", ...Object.values(e).map((v) => String(v))]
      : [String(e)];
  return secrets.some((s) => seen.some((t) => t.includes(s)));
};

type Conn = postgres.Sql | postgres.TransactionSql;

function wrap(sql: Conn, end: () => Promise<void>, secrets: string[]): SqlDriver {
  const safe = (e: unknown) =>
    leaks(e, secrets) ? withoutSecrets("database error", e, secrets) : e;
  return {
    async exec(text, params) {
      try {
        // biome-ignore lint/suspicious/noExplicitAny: the driver types parameters narrowly; ours are plain values
        const rows = await sql.unsafe(text, params.length > 0 ? (params as any[]) : undefined);
        return {
          rows: rows as unknown as Record<string, unknown>[],
          count: rows.count ?? rows.length,
        };
      } catch (e) {
        throw safe(e);
      }
    },
    begin: (fn) =>
      (sql as postgres.Sql)
        .begin((tx) => fn(wrap(tx, async () => {}, secrets)))
        .catch((e: unknown) => {
          throw safe(e);
          // biome-ignore lint/suspicious/noExplicitAny: `begin` types its result through a union
        }) as Promise<any>,
    end,
  };
}

export function postgresSql(url: string, o: PostgresOptions = {}): Sql {
  const secrets = secretsOf(url);
  const options = {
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
  };
  let client: postgres.Sql<{ bigint: number }>;
  try {
    const socket = socketTarget(url);
    // `path` is the driver's own option for a socket file (not in its type declarations)
    client = socket
      ? postgres({ ...options, host: "localhost", ...socket } as typeof options)
      : postgres(url, options);
  } catch (e) {
    // a parse error carries the whole input: it must not reach a log
    throw withoutSecrets("could not set up the database connection", e, secrets);
  }
  return makeSql(
    wrap(client as unknown as postgres.Sql, () => client.end({ timeout: 5 }), secrets),
    o.schema,
  );
}
