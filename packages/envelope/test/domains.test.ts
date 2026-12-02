import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DOMAIN_ENTRIES, DOMAIN_NAMES, domain } from "../src/domains.js";
import { kmac } from "../src/v2/crypto.js";

// The registry rules (E-3): one entry per string, a string is never reused for another purpose, and every
// `liro/v2/…` or `liro/bridge/2/…` literal anywhere in source is registered. A new string without an entry fails.
const ROOT = join(import.meta.dirname, "..", "..", "..");

function sources(dir: string, out: string[] = []): string[] {
  let names: string[] = [];
  try {
    names = readdirSync(dir);
  } catch {
    return out;
  }
  for (const n of names) {
    if (["node_modules", "dist", ".svelte-kit", "build", "vectors", "g1-evidence"].includes(n))
      continue;
    const p = join(dir, n);
    if (statSync(p).isDirectory()) sources(p, out);
    else if (/\.(ts|tsx|svelte|svx|mjs|js)$/.test(n) && !/\.test\./.test(n)) out.push(p);
  }
  return out;
}

const LITERAL = /["'`](liro\/(?:v2|bridge\/2)\/[a-z0-9][a-z0-9-]*)["'`]/g;

describe("the domain registry", () => {
  it("has unique names and unique strings, in the expected shape", () => {
    expect(new Set(DOMAIN_ENTRIES.map((e) => e.name)).size).toBe(DOMAIN_ENTRIES.length);
    expect(new Set(DOMAIN_ENTRIES.map((e) => e.id)).size).toBe(DOMAIN_ENTRIES.length);
    for (const e of DOMAIN_ENTRIES) {
      if (e.use === "structure") expect(e.id, e.name).toMatch(/^LIRO-[A-Z]+\/[0-9]+$/);
      else expect(e.id, e.name).toMatch(/^liro\/(?:v2|bridge\/2)\/[a-z0-9]+(?:-[a-z0-9]+)*$/);
      expect(e.purpose.length, e.name).toBeGreaterThan(5);
      expect(["envelope", "keys", "bridge", "services"]).toContain(e.owner);
    }
  });

  it("the TypeScript name list and the JSON say the same thing", () => {
    expect([...DOMAIN_NAMES].sort()).toEqual(DOMAIN_ENTRIES.map((e) => e.name).sort());
    for (const n of DOMAIN_NAMES) expect(domain(n).length).toBeGreaterThan(0);
  });

  it("no registered KMAC string is a prefix of another (a prefix could be confused for it), except the reviewed pair", () => {
    // A KMAC customisation string is encoded WITH ITS LENGTH (SP 800-185 encode_string), so one that extends another gives an
    // unrelated output (proved in the next test). Each such pair is reviewed and listed here; a new one fails until it is.
    const reviewed = new Set(["liro/bridge/2/pair-key|liro/bridge/2/pair-key-link"]);
    for (const a of DOMAIN_ENTRIES) {
      for (const b of DOMAIN_ENTRIES) {
        if (a !== b && a.use === b.use && a.id.startsWith(`${b.id}-`) && a.use === "kmac") {
          expect(reviewed.has(`${b.id}|${a.id}`), `${b.id} is a prefix of ${a.id}`).toBe(true);
        }
      }
    }
  });

  it("a KMAC string that extends another gives an unrelated output (the length is part of the customisation)", () => {
    const key = new Uint8Array(32).fill(7);
    const msg = new Uint8Array([1, 2, 3]);
    const a = kmac("BRIDGE_PAIR_KEY", key, msg, 32);
    const b = kmac("BRIDGE_PAIR_KEY_LINK", key, msg, 32);
    expect(Buffer.from(a).toString("hex")).not.toBe(Buffer.from(b).toString("hex"));
    // and the output length is bound in as well
    expect(Buffer.from(kmac("BRIDGE_CONFIRM", key, msg, 4)).toString("hex")).not.toBe(
      Buffer.from(kmac("BRIDGE_CONFIRM", key, msg, 32).subarray(0, 4)).toString("hex"),
    );
  });

  it("every liro/v2 and liro/bridge/2 string used in any package's source is registered", () => {
    const registered = new Set(DOMAIN_ENTRIES.map((e) => e.id));
    const bad: string[] = [];
    for (const top of ["packages", "services", "apps", "web/src", "scripts"]) {
      for (const f of sources(join(ROOT, top))) {
        if (f.endsWith("domains.ts")) continue;
        const text = readFileSync(f, "utf8");
        for (const m of text.matchAll(LITERAL)) {
          if (!registered.has(m[1] as string)) bad.push(`${f.slice(ROOT.length + 1)}: ${m[1]}`);
        }
      }
    }
    expect(bad).toEqual([]);
  });

  it("the Python twin uses only registered strings", () => {
    const registered = new Set(DOMAIN_ENTRIES.map((e) => e.id));
    const dir = join(ROOT, "packages", "envelope", "test", "vectors", "v2", "twin");
    const bad: string[] = [];
    for (const f of readdirSync(dir).filter((x) => x.endsWith(".py"))) {
      for (const m of readFileSync(join(dir, f), "utf8").matchAll(
        /["'](liro\/(?:v2|bridge\/2)\/[a-z0-9][a-z0-9-]*)["']/g,
      )) {
        if (!registered.has(m[1] as string)) bad.push(`${f}: ${m[1]}`);
      }
    }
    expect(bad).toEqual([]);
  });
});
