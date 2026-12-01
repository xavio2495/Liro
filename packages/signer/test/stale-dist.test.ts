import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { BUILT_PACKAGES, isStale, newestSourceMtime } from "../../../vitest.global-setup.js";

const SEC = 1000;
const at = (file: string, unixSeconds: number) => utimesSync(file, unixSeconds, unixSeconds);

describe("isStale: a build is only trusted when it is newer than every source file", () => {
  let pkg: string;
  beforeAll(() => {
    pkg = mkdtempSync(join(tmpdir(), "liro-stale-"));
    mkdirSync(join(pkg, "src/deep"), { recursive: true });
    mkdirSync(join(pkg, "dist"));
  });
  afterAll(() => rmSync(pkg, { recursive: true, force: true }));

  it("a missing build is stale", () => {
    writeFileSync(join(pkg, "src/a.ts"), "export {}");
    expect(isStale(pkg, "dist/out.js")).toBe(true);
  });

  it("a build newer than all sources is fresh", () => {
    writeFileSync(join(pkg, "dist/out.js"), "");
    at(join(pkg, "src/a.ts"), 1_000);
    at(join(pkg, "dist/out.js"), 2_000);
    expect(isStale(pkg, "dist/out.js")).toBe(false);
  });

  it("a source touched after the build makes it stale, however deep it is", () => {
    writeFileSync(join(pkg, "src/deep/b.ts"), "export {}");
    at(join(pkg, "src/deep/b.ts"), 3_000);
    expect(newestSourceMtime(join(pkg, "src"))).toBe(3_000 * SEC);
    expect(isStale(pkg, "dist/out.js")).toBe(true);
  });

  it("only .ts files count: a newer notes file does not force a rebuild", () => {
    at(join(pkg, "src/deep/b.ts"), 1_500);
    writeFileSync(join(pkg, "src/notes.txt"), "x");
    at(join(pkg, "src/notes.txt"), 9_000);
    expect(isStale(pkg, "dist/out.js")).toBe(false);
  });
});

describe("the packages the setup builds", () => {
  const root = fileURLToPath(new URL("../../../", import.meta.url));

  it("are built before this test file runs, and are not stale", () => {
    for (const { dir, marker } of BUILT_PACKAGES) {
      const pkg = join(root, dir);
      expect(existsSync(join(pkg, marker)), `${dir}/${marker}`).toBe(true);
      expect(isStale(pkg, marker), `${dir} build is older than its source`).toBe(false);
    }
  });

  it("build the envelope before the signer (the signer reads the envelope's dist)", () => {
    expect(BUILT_PACKAGES.map((p) => p.dir)).toEqual(["packages/envelope", "packages/signer"]);
  });
});
