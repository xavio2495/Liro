// Counters and single-use markers that must outlive one instance: on a host that scales to zero, or runs two copies, an
// in-memory map forgets (or splits) what a limit is counting. Both interfaces are async; the memory versions are the default
// (one process, tests), the Postgres versions are the same behaviour in two small tables.
import type { Sql } from "./sql.js";

/** A fixed-window counter per key: the window opens at the first counted add. */
export interface Limiter {
  /** Seconds until the window frees up if adding `amount` would exceed `limit`, else 0. */
  wait(key: string, amount: number, window: number, limit: number, now: number): Promise<number>;
  add(key: string, amount: number, window: number, now: number): Promise<void>;
  gc(now: number, maxWindow: number): Promise<void>;
}

/** Marks that can be taken once until they expire (a spent proof of work, a used receipt). */
export interface Once {
  /**
   * True when the mark was free (or its time had run out) and is now held until `until`; false when it is held. `holder` names
   * who took it, so only that holder can give it back.
   */
  claim(key: string, until: number, now: number, holder?: string): Promise<boolean>;
  /**
   * Gives a mark back (the request that took it did nothing). With `holder`, only if the mark is still that holder's: a run
   * that overran its time must not free the mark of the run that took over.
   */
  release(key: string, holder?: string): Promise<void>;
  /** Moves the end of a mark this holder still holds (a heartbeat); false when it is no longer this holder's. */
  extend(key: string, until: number, holder: string): Promise<boolean>;
  gc(now: number): Promise<void>;
}

/**
 * The window of a key starts at its first counted `add`, as in Postgres. (`Windows` starts it at the first look, which only
 * differs when someone looks and counts nothing; the two limiters are kept identical so a test on one holds for the other.)
 */
export class MemoryLimiter implements Limiter {
  private readonly m = new Map<string, { start: number; n: number }>();
  async wait(key: string, amount: number, window: number, limit: number, now: number) {
    const s = this.m.get(key);
    if (!s || now - s.start >= window) return amount > limit ? Math.max(1, window) : 0;
    return s.n + amount > limit ? Math.max(1, s.start + window - now) : 0;
  }
  async add(key: string, amount: number, window: number, now: number) {
    const s = this.m.get(key);
    if (!s || now - s.start >= window) this.m.set(key, { start: now, n: amount });
    else s.n += amount;
  }
  async gc(now: number, maxWindow: number) {
    for (const [k, s] of this.m) if (now - s.start >= maxWindow) this.m.delete(k);
  }
}

export class MemoryOnce implements Once {
  private readonly m = new Map<string, { until: number; holder: string | undefined }>();
  async claim(key: string, until: number, now: number, holder?: string) {
    const cur = this.m.get(key);
    if (cur !== undefined && cur.until > now) return false;
    this.m.set(key, { until, holder });
    return true;
  }
  async release(key: string, holder?: string) {
    if (holder !== undefined && this.m.get(key)?.holder !== holder) return;
    this.m.delete(key);
  }
  async extend(key: string, until: number, holder: string) {
    const cur = this.m.get(key);
    if (!cur || cur.holder !== holder) return false;
    cur.until = until;
    return true;
  }
  async gc(now: number) {
    for (const [k, v] of this.m) if (v.until <= now) this.m.delete(k);
  }
}

/** The tables the two Postgres classes use; a service adds this to its own migrations. */
export const STATE_MIGRATION = `
  CREATE TABLE rate_windows(key TEXT PRIMARY KEY, start BIGINT NOT NULL, n BIGINT NOT NULL);
  CREATE TABLE once_marks(key TEXT PRIMARY KEY, until BIGINT NOT NULL, holder TEXT);
  CREATE INDEX once_marks_until ON once_marks(until);
`;

export class PgLimiter implements Limiter {
  constructor(private readonly sql: Sql) {}

  async wait(key: string, amount: number, window: number, limit: number, now: number) {
    const r = await this.sql.get<{ start: number; n: number }>(
      "SELECT start, n FROM rate_windows WHERE key = ?",
      [key],
    );
    if (!r || now - r.start >= window) return amount > limit ? Math.max(1, window) : 0;
    return r.n + amount > limit ? Math.max(1, r.start + window - now) : 0;
  }

  async add(key: string, amount: number, window: number, now: number) {
    // one statement: a window that has run out starts again at `now`
    await this.sql.run(
      `INSERT INTO rate_windows(key, start, n) VALUES(?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET
         start = CASE WHEN ? - rate_windows.start >= ? THEN ? ELSE rate_windows.start END,
         n = CASE WHEN ? - rate_windows.start >= ? THEN ? ELSE rate_windows.n + ? END`,
      [key, now, amount, now, window, now, now, window, amount, amount],
    );
  }

  async gc(now: number, maxWindow: number) {
    await this.sql.run("DELETE FROM rate_windows WHERE ? - start >= ?", [now, maxWindow]);
  }
}

export class PgOnce implements Once {
  constructor(private readonly sql: Sql) {}

  async claim(key: string, until: number, now: number, holder?: string) {
    const n = await this.sql.run(
      `INSERT INTO once_marks(key, until, holder) VALUES(?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET until = excluded.until, holder = excluded.holder WHERE once_marks.until <= ?`,
      [key, until, holder ?? null, now],
    );
    return n > 0;
  }

  async release(key: string, holder?: string) {
    if (holder === undefined) await this.sql.run("DELETE FROM once_marks WHERE key = ?", [key]);
    else await this.sql.run("DELETE FROM once_marks WHERE key = ? AND holder = ?", [key, holder]);
  }

  async extend(key: string, until: number, holder: string) {
    return (
      (await this.sql.run("UPDATE once_marks SET until = ? WHERE key = ? AND holder = ?", [
        until,
        key,
        holder,
      ])) > 0
    );
  }

  async gc(now: number) {
    await this.sql.run("DELETE FROM once_marks WHERE until <= ?", [now]);
  }
}
