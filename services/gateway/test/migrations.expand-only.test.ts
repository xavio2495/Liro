// The database rule: expand, then contract. The previous release keeps serving while a new one migrates the shared database
// (and keeps serving if the new one fails its check), so a migration may only add. Removing something comes one release after
// the last code that used it: list that migration here, with the release that stopped using it.
import { STATE_MIGRATION } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { offences } from "../../service-kit/test/support/expand-only.js";
import { PG_MIGRATIONS } from "../src/store-pg.js";

const CONTRACT_STEPS: Record<number, string> = {};

describe("gateway migrations only expand", () => {
  it("contain nothing but allowed statements (unless listed as a contract step)", () => {
    for (const [i, m] of [...PG_MIGRATIONS, STATE_MIGRATION].entries())
      if (!CONTRACT_STEPS[i]) expect(offences(m), `migration ${i + 1}`).toEqual([]);
  });

  it("the check sees what it should", () => {
    for (const bad of [
      "ALTER TABLE blobs DROP COLUMN size",
      "ALTER TABLE blobs DROP size",
      "ALTER TABLE blobs DROP /* x */ COLUMN size",
      "ALTER TABLE blobs RENAME COLUMN size TO s",
      "ALTER TABLE blobs ALTER COLUMN size SET NOT NULL",
      "ALTER TABLE blobs ALTER size SET NOT NULL",
      "ALTER TABLE blobs ALTER size TYPE TEXT",
      "ALTER TABLE blobs ADD COLUMN x TEXT NOT NULL",
      "ALTER TABLE blobs ADD x TEXT NOT NULL",
      "ALTER TABLE blobs ADD COLUMN a INT DEFAULT 0; ALTER TABLE blobs ADD COLUMN b TEXT NOT NULL",
      "ALTER TABLE blobs ADD COLUMN a INT DEFAULT 0, ADD COLUMN b TEXT NOT NULL",
      "ALTER TABLE blobs ADD UNIQUE (size)",
      "ALTER TABLE blobs ADD CHECK (size > 0)",
      "ALTER TABLE blobs ADD CONSTRAINT c CHECK (size > 0)",
      "ALTER TABLE blobs ADD COLUMN u TEXT UNIQUE",
      "CREATE UNIQUE INDEX u ON blobs(size)",
      "DROP TABLE uploads",
      "DROP INDEX blobs_upload",
      "DELETE FROM uploads",
      "UPDATE blobs SET size = 0",
      "TRUNCATE uploads",
      "CREATE TABLE n(a TEXT); ALTER TABLE blobs DROP size",
    ])
      expect(offences(bad), bad).not.toEqual([]);
    for (const ok of [
      "CREATE TABLE t(a TEXT NOT NULL, b BIGINT NOT NULL CHECK (b > 0), UNIQUE(a, b))",
      "CREATE TABLE IF NOT EXISTS t(a TEXT)",
      "CREATE TABLE t(a TEXT); CREATE UNIQUE INDEX t_a ON t(a)",
      "CREATE INDEX i ON blobs(size, state)",
      "ALTER TABLE blobs ADD COLUMN x TEXT",
      "ALTER TABLE blobs ADD y BIGINT NOT NULL DEFAULT 0",
      "ALTER TABLE blobs ADD COLUMN IF NOT EXISTS z TEXT DEFAULT 'a;b'; -- DROP TABLE no\n",
    ])
      expect(offences(ok), ok).toEqual([]);
  });
});
