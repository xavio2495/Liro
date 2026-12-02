import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { MAINNET_OPT_IN_VAR } from "@liro/envelope";
import { describe, expect, it } from "vitest";

// The example file and the code must agree: no variable that nothing reads, and none read that nobody can find.
const root = (p: string) => fileURLToPath(new URL(`../../../${p}`, import.meta.url));
const SRC = fileURLToPath(new URL("../src/", import.meta.url));

const exampleVars = (): string[] =>
  readFileSync(root(".env.example"), "utf8")
    .split("\n")
    .filter((l) => /^[A-Z][A-Z0-9_]*=/.test(l))
    .map((l) => l.slice(0, l.indexOf("=")));

const varsReadBySource = (): Set<string> => {
  const found = new Set<string>();
  const walk = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
      e.isDirectory()
        ? walk(`${dir}${e.name}/`)
        : e.name.endsWith(".ts")
          ? [`${dir}${e.name}`]
          : [],
    );
  for (const f of walk(SRC)) {
    const text = readFileSync(f, "utf8");
    for (const m of text.matchAll(/\benv\??\.([A-Z][A-Z0-9_]*)/g)) found.add(m[1] as string);
  }
  // variables the signer reads through the envelope's profile module
  found.add(MAINNET_OPT_IN_VAR);
  return found;
};

describe(".env.example matches what the CLI reads", () => {
  it("every variable in the example is read by the source", () => {
    const read = varsReadBySource();
    for (const v of exampleVars())
      expect(read.has(v), `${v} is in .env.example but nothing reads it`).toBe(true);
  });

  it("every variable the source reads is in the example, except the mnemonic (it must never be there)", () => {
    const listed = new Set(exampleVars());
    for (const v of varsReadBySource()) {
      if (v === "QORE_MNEMONIC") continue;
      if (v === "XDG_CACHE_HOME" || v === "XDG_CONFIG_HOME") continue; // standard directory variables, not Liro settings
      expect(listed.has(v), `${v} is read by the CLI but missing from .env.example`).toBe(true);
    }
  });

  it("the example never carries a mnemonic, and its examples do not put one on a command line", () => {
    const text = readFileSync(root(".env.example"), "utf8");
    expect(exampleVars()).not.toContain("QORE_MNEMONIC");
    expect(text).not.toMatch(/QORE_MNEMONIC\s*=\s*"?[a-z]+ [a-z]+/);
  });

  it("it says plainly that the CLI does not load it by itself", () => {
    expect(readFileSync(root(".env.example"), "utf8")).toMatch(/does NOT read this file by itself/);
  });
});
