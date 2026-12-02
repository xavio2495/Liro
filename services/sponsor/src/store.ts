import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

export type OnboardState = "granting" | "granted" | "used" | "revoked" | "expired" | "failed";

export interface OnboardRow {
  address: string;
  state: OnboardState;
  spendLimitUqor: number;
  createdAt: number;
  /** When the grant lapses on chain (Unix seconds). */
  expiresAt: number;
  txHash: string | null;
  error: string | null;
}

const MIGRATIONS = [
  `CREATE TABLE onboard(
    address TEXT PRIMARY KEY, state TEXT NOT NULL, spend_limit INTEGER NOT NULL, created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL, tx_hash TEXT, error TEXT);
   CREATE INDEX onboard_state ON onboard(state, expires_at);`,
];

type Row = Record<string, unknown>;
const toRow = (r: Row): OnboardRow => ({
  address: r.address as string,
  state: r.state as OnboardState,
  spendLimitUqor: r.spend_limit as number,
  createdAt: r.created_at as number,
  expiresAt: r.expires_at as number,
  txHash: (r.tx_hash as string | null) ?? null,
  error: (r.error as string | null) ?? null,
});

export class SponsorStore {
  private readonly db: DatabaseSync;
  constructor(path: string) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path);
    this.db.exec(
      "PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA synchronous = FULL;",
    );
    const v = (this.db.prepare("PRAGMA user_version").get() as { user_version: number })
      .user_version;
    for (let i = v; i < MIGRATIONS.length; i++) {
      this.db.exec("BEGIN");
      try {
        this.db.exec(MIGRATIONS[i] as string);
        this.db.exec(`PRAGMA user_version = ${i + 1}`);
        this.db.exec("COMMIT");
      } catch (e) {
        this.db.exec("ROLLBACK");
        throw e;
      }
    }
  }

  get(address: string): OnboardRow | undefined {
    const r = this.db.prepare("SELECT * FROM onboard WHERE address = ?").get(address) as
      | Row
      | undefined;
    return r ? toRow(r) : undefined;
  }

  put(row: OnboardRow): void {
    this.db
      .prepare(
        "INSERT OR REPLACE INTO onboard(address, state, spend_limit, created_at, expires_at, tx_hash, error) VALUES(?,?,?,?,?,?,?)",
      )
      .run(
        row.address,
        row.state,
        row.spendLimitUqor,
        row.createdAt,
        row.expiresAt,
        row.txHash,
        row.error,
      );
  }

  setState(address: string, state: OnboardState, error: string | null = null): void {
    this.db
      .prepare("UPDATE onboard SET state = ?, error = ? WHERE address = ?")
      .run(state, error, address);
  }

  /** Grants that need attention: lapsed ones, and those still marked granted (the sweeper checks their key state). */
  grantedRows(limit: number): OnboardRow[] {
    return (
      this.db
        .prepare(
          "SELECT * FROM onboard WHERE state IN ('granted','granting') ORDER BY created_at LIMIT ?",
        )
        .all(limit) as Row[]
    ).map(toRow);
  }

  purge(now: number): void {
    this.db
      .prepare(
        "DELETE FROM onboard WHERE state IN ('used','revoked','expired','failed') AND created_at <= ?",
      )
      .run(now - 30 * 86_400);
  }

  /** A cheap read: throws when the database cannot be used (for the readiness probe). */
  ping(): void {
    this.db.prepare("SELECT 1").get();
  }

  close(): void {
    this.db.close();
  }
}
