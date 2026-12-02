import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { BUILT_PACKAGES, isStale, newestSourceMtime } from "../../../vitest.global-setup.js";

const SEC = 1000;
const at = (file: string, unixSeconds: number) => utimesSync(file, unixSeconds, unixSeconds);

describe("isStale: a build is only trusted when it is newer than every source file", () => {
  // every test makes its OWN package directory, so the order the tests run in (or a shuffled run) cannot matter
  const made: string[] = [];
  afterAll(() => {
    for (const d of made) rmSync(d, { recursive: true, force: true });
  });
  /** a package with src/a.ts at 1000 s; `build` writes dist/out.js at the given time */
  const pkgWith = (o: { build?: number } = {}) => {
    const pkg = mkdtempSync(join(tmpdir(), "liro-stale-"));
    made.push(pkg);
    mkdirSync(join(pkg, "src/deep"), { recursive: true });
    mkdirSync(join(pkg, "dist"));
    writeFileSync(join(pkg, "src/a.ts"), "export {}");
    at(join(pkg, "src/a.ts"), 1_000);
    if (o.build !== undefined) {
      writeFileSync(join(pkg, "dist/out.js"), "");
      at(join(pkg, "dist/out.js"), o.build);
    }
    return pkg;
  };

  it("a missing build is stale", () => {
    expect(isStale(pkgWith(), "dist/out.js")).toBe(true);
  });

  it("a build newer than all sources is fresh", () => {
    expect(isStale(pkgWith({ build: 2_000 }), "dist/out.js")).toBe(false);
  });

  it("a source touched after the build makes it stale, however deep it is", () => {
    const pkg = pkgWith({ build: 2_000 });
    writeFileSync(join(pkg, "src/deep/b.ts"), "export {}");
    at(join(pkg, "src/deep/b.ts"), 3_000);
    expect(newestSourceMtime(join(pkg, "src"))).toBe(3_000 * SEC);
    expect(isStale(pkg, "dist/out.js")).toBe(true);
  });

  it("only .ts files count: a newer notes file does not force a rebuild", () => {
    const pkg = pkgWith({ build: 2_000 });
    writeFileSync(join(pkg, "src/notes.txt"), "x");
    at(join(pkg, "src/notes.txt"), 9_000);
    expect(isStale(pkg, "dist/out.js")).toBe(false);
  });
});

describe("the packages the setup builds", () => {
  const root = fileURLToPath(new URL("../../../", import.meta.url));

  it("are built before this test file runs, and are not stale", () => {
    for (const { dir, marker, ...rest } of BUILT_PACKAGES) {
      const pkg = join(root, dir);
      const deps = "dependsOnDist" in rest ? rest.dependsOnDist : [];
      expect(existsSync(join(pkg, marker)), `${dir}/${marker}`).toBe(true);
      expect(
        isStale(pkg, marker, deps, root),
        `${dir} build is older than its source or its dependencies`,
      ).toBe(false);
    }
  });

  it("build the envelope and the ABI package before the signer (the signer reads their dist)", () => {
    // only the order that matters: what the signer reads is built before it (other packages may be added to the list)
    const dirs = BUILT_PACKAGES.map((p) => p.dir as string);
    const at = (d: string) => dirs.indexOf(d);
    for (const d of ["packages/envelope", "packages/abi", "services/chain-reader"]) {
      expect(at(d), `${d} is built`).toBeGreaterThanOrEqual(0);
      expect(at(d), `${d} is built before the signer`).toBeLessThan(at("packages/signer"));
    }
    expect(at("packages/envelope")).toBeLessThan(at("packages/abi"));
    expect(new Set(dirs).size).toBe(dirs.length); // none twice
  });
});

describe("a build is also stale when a package it was built from was rebuilt (SIG-S-47)", () => {
  it("isStale: a newer dependency build makes the bundle stale even though its own sources are old", () => {
    const root = mkdtempSync(join(tmpdir(), "liro-dep-"));
    try {
      mkdirSync(join(root, "pkg/src"), { recursive: true });
      mkdirSync(join(root, "pkg/dist"));
      mkdirSync(join(root, "dep/dist/sub"), { recursive: true });
      writeFileSync(join(root, "pkg/src/a.ts"), "");
      writeFileSync(join(root, "pkg/dist/bundle.mjs"), "");
      writeFileSync(join(root, "dep/dist/sub/x.js"), "");
      at(join(root, "pkg/src/a.ts"), 1_000);
      at(join(root, "pkg/dist/bundle.mjs"), 2_000);
      at(join(root, "dep/dist/sub/x.js"), 1_500);
      expect(isStale(join(root, "pkg"), "dist/bundle.mjs", ["dep/dist"], root)).toBe(false);
      at(join(root, "dep/dist/sub/x.js"), 3_000);
      expect(isStale(join(root, "pkg"), "dist/bundle.mjs", ["dep/dist"], root)).toBe(true);
      // not listed as a dependency: not considered
      expect(isStale(join(root, "pkg"), "dist/bundle.mjs", [], root)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("the signer's build is declared to depend on the envelope's and the ABI package's dist", () => {
    const signer = BUILT_PACKAGES.find((p) => p.dir === "packages/signer");
    const deps = signer && "dependsOnDist" in signer ? signer.dependsOnDist : [];
    expect(deps).toContain("packages/envelope/dist");
    expect(deps).toContain("packages/abi/dist");
    expect(deps).toContain("services/chain-reader/dist");
  });
});
