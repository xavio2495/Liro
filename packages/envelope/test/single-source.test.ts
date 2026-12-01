import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { DEFAULT_DEPLOYMENT, LIRO } from "../src/config.js";

// One source of truth: the deployed contract, its code hash and the chain id are written once, in
// packages/envelope/src/config.ts. A second copy in any source file fails this test.
// STRAGGLERS are copies that have not been migrated yet. The list can only shrink: a straggler that has been
// cleaned up must be removed here too, and a new copy anywhere else fails.

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const HOME = "packages/envelope/src/config.ts";

const PROFILES_HOME = "packages/envelope/src/profiles.ts";
const HOMES: Record<string, string> = { gateways: PROFILES_HOME };

const STRAGGLERS: Record<string, string[]> = {
  // the web app still builds its CSP and defaults from its own copies; it moves to PROFILES (dev-2)
  gateways: ["apps/web/src/config.ts", "web/src/lib/room/config.ts", "web/vite.config.ts"],
  contract: ["apps/web/src/config.ts"],
  codeHash: ["apps/web/src/config.ts"],
  chainId: ["apps/web/src/config.ts", "apps/web/src/rest.ts"],
};

const PATTERNS: Record<string, RegExp> = {
  contract: new RegExp(DEFAULT_DEPLOYMENT.contract.slice(2), "i"),
  codeHash: new RegExp(DEFAULT_DEPLOYMENT.codeHash.slice(2), "i"),
  chainId: new RegExp(`"${LIRO.chainId}"`),
  // the public testnet gateways live in the network profile, once
  gateways: /(?:evm|api|rpc)-testnet\.qore\.host/,
};

function sources(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "dist" || name === ".next") continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) sources(p, out);
    else if (/\.(ts|tsx|mjs|js)$/.test(name)) out.push(p);
  }
  return out;
}

function roots(): string[] {
  const dirs: string[] = [];
  for (const group of ["packages", "apps"]) {
    const g = join(ROOT, group);
    if (!existsSync(g)) continue;
    for (const pkg of readdirSync(g)) dirs.push(join(g, pkg, "src"));
  }
  dirs.push(join(ROOT, "web/src"), join(ROOT, "web/app"), join(ROOT, "web/lib"));
  return dirs;
}

/** Build-time config files outside any src directory that can also carry a copy. */
function extraFiles(): string[] {
  return ["web/vite.config.ts"].map((f) => join(ROOT, f)).filter((f) => existsSync(f));
}

describe("the Liro constants have one home", () => {
  const files = [...roots().flatMap((d) => sources(d)), ...extraFiles()];
  for (const [name, re] of Object.entries(PATTERNS)) {
    const home = HOMES[name] ?? HOME;
    it(`${name} is defined in ${home} and nowhere else (except the listed stragglers)`, () => {
      const found = files
        .filter((f) => re.test(readFileSync(f, "utf8")))
        .map((f) => relative(ROOT, f))
        .filter((f) => f !== home)
        .sort();
      expect(readFileSync(join(ROOT, home), "utf8")).toMatch(re);
      expect(found).toEqual([...(STRAGGLERS[name] ?? [])].sort());
    });
  }
});

describe("the shared config cannot be changed at run time", () => {
  it("every exported config object is frozen", async () => {
    const cfg = await import("../src/config.js");
    for (const [name, obj] of Object.entries({
      LIRO: cfg.LIRO,
      DEFAULT_DEPLOYMENT: cfg.DEFAULT_DEPLOYMENT,
      CARD_AGE: cfg.CARD_AGE,
      FILE_LIMITS: cfg.FILE_LIMITS,
      NETWORK_POLICY: cfg.NETWORK_POLICY,
    })) {
      expect(Object.isFrozen(obj), name).toBe(true);
      expect(() => {
        (obj as Record<string, unknown>).injected = 1;
      }, name).toThrow(TypeError);
    }
  });
});
