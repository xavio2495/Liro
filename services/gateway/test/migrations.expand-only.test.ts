// The database rule: expand, then contract. The previous release keeps serving while a new one migrates the shared database
// (and keeps serving if the new one fails its check), so a migration may only add. Removing something comes one release after
// the last code that used it: list that migration here, with the release that stopped using it.
import { STATE_MIGRATION } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { PG_MIGRATIONS } from "../src/store-pg.js";

const CONTRACT_STEPS: Record<number, string> = {};
const FORBIDDEN =
  /\b(DROP\s+(TABLE|COLUMN|CONSTRAINT|SCHEMA)|RENAME\b|ALTER\s+COLUMN|ADD\s+CONSTRAINT|TRUNCATE)\b/i;
const NEEDS_DEFAULT = /ADD\s+COLUMN(?:(?!;)[\s\S])*?NOT\s+NULL(?![^;]*DEFAULT)/i;

const offence = (sql: string): string | null =>
  FORBIDDEN.exec(sql)?.[0] ??
  (NEEDS_DEFAULT.test(sql) && !/ADD\s+COLUMN[^;]*DEFAULT/i.test(sql)
    ? "ADD COLUMN NOT NULL without DEFAULT"
    : null);

describe("gateway migrations only expand", () => {
  it("drop, rename and tighten nothing (unless listed as a contract step)", () => {
    for (const [i, m] of [...PG_MIGRATIONS, STATE_MIGRATION].entries())
      if (!CONTRACT_STEPS[i]) expect(offence(m), `migration ${i + 1}`).toBeNull();
  });

  it("the check sees what it should", () => {
    for (const bad of [
      "ALTER TABLE blobs DROP COLUMN size",
      "ALTER TABLE blobs RENAME COLUMN size TO s",
      "DROP TABLE uploads",
      "ALTER TABLE blobs ALTER COLUMN size SET NOT NULL",
      "ALTER TABLE blobs ADD COLUMN x TEXT NOT NULL",
    ])
      expect(offence(bad), bad).not.toBeNull();
    for (const ok of [
      "CREATE TABLE t(a TEXT NOT NULL)",
      "ALTER TABLE blobs ADD COLUMN x TEXT",
      "ALTER TABLE blobs ADD COLUMN y BIGINT NOT NULL DEFAULT 0",
      "CREATE INDEX i ON blobs(size)",
    ])
      expect(offence(ok), ok).toBeNull();
  });
});
