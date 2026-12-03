// The database rule, as a check: expand, then contract. A migration may only ADD, in ways the release before it can live
// with. It is an allow-list: a statement of any other kind is an offence, however it is spelled. A deliberate contract step
// (removing what no running release uses any more) is listed by its index where the check is called.

/** Comments out, then statements split on `;` outside quotes and `$$ ... $$` bodies (one pass, as Postgres reads it). */
export function statements(sql: string): string[] {
  const token = /\/\*[\s\S]*?\*\/|--[^\n]*|'(?:[^']|'')*'|\$\$[\s\S]*?\$\$|;|[\s\S]/g;
  const out: string[] = [];
  let current = "";
  for (const [t] of sql.matchAll(token)) {
    if (t.startsWith("/*") || t.startsWith("--")) current += " ";
    else if (t === ";") {
      out.push(current);
      current = "";
    } else current += t;
  }
  out.push(current);
  return out.map((s) => s.replace(/\s+/g, " ").trim()).filter(Boolean);
}

/** The text with everything inside parentheses and quotes removed: what is left is the statement's own words. */
function topLevel(s: string): string {
  let depth = 0;
  let out = "";
  for (const ch of s.replace(/'(?:[^']|'')*'/g, "''")) {
    if (ch === "(") depth++;
    else if (ch === ")") depth--;
    else if (depth === 0) out += ch;
  }
  return out;
}

const CREATE_TABLE = /^CREATE TABLE (?:IF NOT EXISTS )?([a-z_][a-z0-9_]*) ?\(/i;
const CREATE_INDEX =
  /^CREATE (UNIQUE )?INDEX (?:IF NOT EXISTS )?[a-z_][a-z0-9_]* ON ([a-z_][a-z0-9_]*) ?\(/i;
const ADD_COLUMN =
  /^ALTER TABLE (?:IF EXISTS )?[a-z_][a-z0-9_]* ADD (?:COLUMN )?(?:IF NOT EXISTS )?([a-z_][a-z0-9_]*) /i;
const NOT_A_COLUMN = /^(constraint|unique|check|primary|foreign|exclude)$/i;

/** Why each offending statement of one migration is refused; empty when the migration only expands. */
export function offences(migration: string): string[] {
  const created = new Set<string>();
  const out: string[] = [];
  for (const s of statements(migration)) {
    const table = CREATE_TABLE.exec(s);
    if (table) {
      created.add((table[1] as string).toLowerCase());
      continue;
    }
    const index = CREATE_INDEX.exec(s);
    if (index) {
      // a unique index on a table that already exists refuses what the old release may still write
      if (index[1] && !created.has((index[2] as string).toLowerCase()))
        out.push(`a unique index on an existing table: ${s}`);
      continue;
    }
    const add = ADD_COLUMN.exec(s);
    if (add && !NOT_A_COLUMN.test(add[1] as string)) {
      const words = topLevel(s);
      if (words.includes(",")) out.push(`more than one action in an ALTER TABLE: ${s}`);
      else if (/\b(unique|primary key|check|references)\b/i.test(words))
        out.push(`a new column with a constraint on what may be written: ${s}`);
      else if (/\bnot null\b/i.test(words) && !/\bdefault\b/i.test(words))
        out.push(`a NOT NULL column without a DEFAULT: ${s}`);
      continue;
    }
    out.push(`not an allowed expanding statement: ${s}`);
  }
  return out;
}
