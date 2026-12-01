import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { cacheDir, enableCompileCache } from "../src/compile-cache.js";

// OPS-06 / S-14: --help must not load the heavy modules, and the compile cache must be private and optional.
const SRC = fileURLToPath(new URL("../src/", import.meta.url));
const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), "liro-startup-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

describe("the entry point stays light", () => {
  it("cli.ts statically imports only help.ts (everything else is loaded on demand)", () => {
    const text = readFileSync(`${SRC}cli.ts`, "utf8");
    const staticImports = [...text.matchAll(/^import .* from "(.+)";$/gm)].map((m) => m[1]);
    expect(staticImports).toEqual(["./help.js"]);
  });

  it("help.ts imports nothing at all", () => {
    expect(readFileSync(`${SRC}help.ts`, "utf8")).not.toMatch(/^import /m);
  });

  it("MEASURED: --help on the built CLI answers well inside the time loading viem and the SDK took (0.35 s)", () => {
    const t0 = Date.now();
    const r = spawnSync(process.execPath, [CLI, "--help"], { encoding: "utf8", timeout: 30_000 });
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/liro-signer/);
    // typically 20 ms; the bound is 10x that so a loaded machine does not make this flaky
    expect(Date.now() - t0).toBeLessThan(300);
  });
});

describe("the compile cache", () => {
  it("lives in the user's cache directory, never in /tmp", () => {
    expect(cacheDir({ XDG_CACHE_HOME: "/home/u/.cache" })).toBe(
      "/home/u/.cache/liro-signer/compile-cache",
    );
    expect(cacheDir({})).toMatch(/\.cache\/liro-signer\/compile-cache$/);
    expect(cacheDir({})).not.toMatch(/^\/tmp/);
  });

  it("is created private (mode 700) and can be switched off", async () => {
    const env = { XDG_CACHE_HOME: join(tmp, "cache") };
    mkdirSync(env.XDG_CACHE_HOME, { mode: 0o700 }); // the user's cache directory exists already: we never create it
    // the check is on the directory it creates, so do not actually enable the cache inside the test runner
    const off = await enableCompileCache({ ...env, LIRO_NO_COMPILE_CACHE: "1" });
    expect(off).toBe(false);
    const r = spawnSync(process.execPath, [CLI, "address"], {
      env: { PATH: process.env.PATH ?? "", ...env },
      encoding: "utf8",
    });
    expect(r.status).toBe(2); // no mnemonic: a usage error, after the cache was set up
    expect(statSync(cacheDir(env)).mode & 0o777).toBe(0o700);
  });

  it("an unwritable cache directory is not an error: the CLI starts anyway", () => {
    const r = spawnSync(process.execPath, [CLI, "address"], {
      env: { PATH: process.env.PATH ?? "", XDG_CACHE_HOME: "/proc/nope" },
      encoding: "utf8",
    });
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/QORE_MNEMONIC/);
  });

  it("a path that makes Node's recursive mkdir spin (/proc/...) cannot hang the CLI: measured, it returns at once", () => {
    const t0 = Date.now();
    const r = spawnSync(process.execPath, [CLI, "address"], {
      env: { PATH: process.env.PATH ?? "", XDG_CACHE_HOME: "/proc/nope" },
      encoding: "utf8",
      timeout: 20_000,
    });
    expect(r.error).toBeUndefined();
    expect(r.status).toBe(2);
    expect(Date.now() - t0).toBeLessThan(5000);
  });

  it("a cache directory that other users can write to is not used", async () => {
    const base = join(tmp, "shared-cache");
    mkdirSync(base, { mode: 0o700 });
    const env = { XDG_CACHE_HOME: base };
    mkdirSync(join(base, "liro-signer"), { mode: 0o700 });
    chmodSync(join(base, "liro-signer"), 0o777);
    expect(await enableCompileCache(env)).toBe(false);
  });
});
