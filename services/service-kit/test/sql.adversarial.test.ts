import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { numberPlaceholders } from "../src/sql.js";

// Probes of the SQL layer (dev-tester). The Postgres paths cannot run here (the test driver is not installed), so what can be
// checked is checked on the text: every statement the services write must survive the `?` -> `$n` rewrite.
const ROOT = join(__dirname, "..", "..");
const FILES = [
  "service-kit/src/state.ts",
  "service-kit/src/sql.ts",
  "gateway/src/store-pg.ts",
  "indexer/src/mirror.ts",
];

/** Every string or template literal that looks like a statement. */
function statements(file: string): string[] {
  const src = readFileSync(join(ROOT, file), "utf8");
  const out: string[] = [];
  for (const m of src.matchAll(/`([^`]*)`|"((?:[^"\\\n]|\\.)*)"/g)) {
    const t = (m[1] ?? m[2] ?? "").trim();
    if (/^(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|WITH)\b/i.test(t)) out.push(t);
  }
  return out;
}

describe("the statements the services write", () => {
  // SQL-2: four statements of the gateway's Postgres store (the sweeper's "expiring" update, the per-address pending-bytes sum,
  // the takedown's withdraw, and the lookup of a blob's documents) have two string literals around a placeholder and are
  // refused by numberPlaceholders at run time ("a statement has a ? inside a string literal"). The Postgres paths have never
  // run (the test driver is not installed), so nothing has met this yet.
  for (const f of FILES) {
    it(`${f}: each survives the placeholder rewrite and keeps its count of parameters`, () => {
      const list = statements(f).filter((s) => !/\$\{/.test(s) && !/\$\d/.test(s));
      for (const s of list) {
        const n = (s.match(/\?/g) ?? []).length;
        const out = numberPlaceholders(s);
        expect((out.match(/\$\d+/g) ?? []).length, s.slice(0, 80)).toBe(n);
        expect(out.includes("?"), s.slice(0, 80)).toBe(false);
      }
    });
  }

  it("found statements at all (the scan is not silently empty)", () => {
    expect(FILES.flatMap(statements).length).toBeGreaterThan(30);
  });
});

describe("the rewrite itself", () => {
  it("numbers the placeholders in order", () => {
    expect(numberPlaceholders("SELECT 1 WHERE a = ? AND b = ?")).toBe(
      "SELECT 1 WHERE a = $1 AND b = $2",
    );
  });

  // SQL-1: the check for "a ? inside a string literal" is a regular expression over the whole statement: it matches the text
  // BETWEEN two literals as if it were one. A statement with a parameter between two literals is refused, though it is valid.
  it("a placeholder between two string literals is a placeholder", () => {
    expect(numberPlaceholders("SELECT 1 WHERE a = 'x' AND b = ? AND c = 'y'")).toBe(
      "SELECT 1 WHERE a = 'x' AND b = $1 AND c = 'y'",
    );
  });

  it("refuses a ? that really is inside a literal", () => {
    expect(() => numberPlaceholders("SELECT 'what?' WHERE a = ?")).toThrow();
  });
});

describe("the scanner's limits fail loudly, never silently", () => {
  it("quotes and doubled quotes inside literals are skipped; an unterminated literal is refused", () => {
    expect(
      numberPlaceholders("SELECT 'it''s fine' WHERE a = ? AND b = '?x'".replace("'?x'", "'x'")),
    ).toBe("SELECT 'it''s fine' WHERE a = $1 AND b = 'x'");
    expect(() => numberPlaceholders("SELECT 'open WHERE a = 1")).toThrow(/unterminated/);
    expect(() => numberPlaceholders("SELECT 'a?' WHERE a = ?")).toThrow(/inside a string literal/);
  });

  it("an apostrophe in a comment, or an E-string with a backslash quote, is refused rather than misnumbered", () => {
    // not used by any statement today; if one is added the scan above and this refusal say so at once
    expect(() => numberPlaceholders("SELECT 1 -- don't\nWHERE a = ?")).toThrow();
    expect(() => numberPlaceholders("SELECT E'it\\'s ?' WHERE a = ?")).toThrow();
  });
});
