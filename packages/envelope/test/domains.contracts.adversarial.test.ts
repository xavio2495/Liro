import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DOMAIN_ENTRIES } from "../src/domains.js";

// The registry test scans TypeScript, JavaScript and the Python twin. The contracts hold domain strings too, and a string that
// only the Solidity knows could be reused in TypeScript for another purpose. These tests close that side (dev-tester).
const ROOT = join(import.meta.dirname, "..", "..", "..");
const solidityFiles = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory()
      ? solidityFiles(join(dir, e.name))
      : e.name.endsWith(".sol")
        ? [join(dir, e.name)]
        : [],
  );

describe("domain strings written in the contracts", () => {
  const files = [
    ...solidityFiles(join(ROOT, "contracts", "src", "v2")),
    ...solidityFiles(join(ROOT, "contracts", "script", "v2")),
  ];
  const literals = files.flatMap((f) =>
    [...readFileSync(f, "utf8").matchAll(/"(liro\/[^"]+)"/g)].map((m) => ({
      file: f.slice(ROOT.length + 1),
      s: m[1] as string,
    })),
  );

  it("were found at all (the scan is not silently empty)", () => {
    expect(files.length).toBeGreaterThan(2);
    expect(literals.length).toBeGreaterThan(0);
  });

  it("every one is registered, and as a keccak string (the only hash a contract computes)", () => {
    const byId = new Map(DOMAIN_ENTRIES.map((e) => [e.id, e]));
    for (const { file, s } of literals) {
      const e = byId.get(s);
      expect(e, `${file}: ${s} is not in domains.json`).toBeDefined();
      expect(e?.use, `${file}: ${s}`).toBe("keccak");
    }
  });

  it("no other registered string is hashed with keccak without the registry saying so", () => {
    // a keccak entry nobody uses is dead weight that someone may later reuse for another purpose
    const used = new Set(literals.map((l) => l.s));
    const sources = readdirSync(join(ROOT, "packages", "envelope", "src", "v2"), {
      recursive: true,
    })
      .filter((n) => String(n).endsWith(".ts"))
      .map((n) => readFileSync(join(ROOT, "packages", "envelope", "src", "v2", String(n)), "utf8"))
      .join("\n");
    for (const e of DOMAIN_ENTRIES.filter((x) => x.use === "keccak")) {
      const inTs = sources.includes(e.id) || sources.includes(`domain("${e.name}")`);
      expect(
        used.has(e.id) || inTs,
        `${e.name} (${e.id}) is registered as keccak and used nowhere`,
      ).toBe(true);
    }
  });
});
