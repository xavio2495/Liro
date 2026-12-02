import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Tests that run the BUILT cli (and anything that imports the envelope's dist) must run against a build of the
 * current source: never against a missing one (the tests would silently skip) or a stale one (a regression in the
 * source would pass because the old build is what ran). Before the suite starts, each package whose newest source
 * file is newer than its build output is rebuilt with tsc; a build error fails the whole run.
 */
export const BUILT_PACKAGES = [
  // order matters: the signer's types come from the envelope's dist
  { dir: "packages/envelope", marker: "dist/index.js" },
  // the V2 contract descriptors and ABIs the signer's deploy command imports (its dist is what the signer resolves)
  { dir: "packages/abi", marker: "dist/index.js" },
  // the contract view readers the signer's bridge composes into its chain reader
  { dir: "services/chain-reader", marker: "dist/index.js" },
  // the signer's build is tsc and then scripts/bundle.mjs, which writes the marker last
  // (it also inlines the envelope, so a newer envelope build makes it stale)
  {
    dir: "packages/signer",
    marker: "dist/main.bundle.mjs",
    after: "scripts/bundle.mjs",
    dependsOnDist: ["packages/envelope/dist", "packages/abi/dist", "services/chain-reader/dist"],
  },
] as const satisfies readonly {
  dir: string;
  marker: string;
  after?: string;
  dependsOnDist?: readonly string[];
}[];

/** Newest modification time (ms) of any .ts file under `dir`; 0 when there is none. */
export function newestSourceMtime(dir: string): number {
  let newest = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) newest = Math.max(newest, newestSourceMtime(path));
    else if (entry.name.endsWith(".ts")) newest = Math.max(newest, statSync(path).mtimeMs);
  }
  return newest;
}

/** Newest modification time (ms) of any .js file under `dir`; 0 when there is none. */
export function newestBuiltMtime(dir: string): number {
  if (!existsSync(dir)) return 0;
  let newest = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) newest = Math.max(newest, newestBuiltMtime(path));
    else if (entry.name.endsWith(".js")) newest = Math.max(newest, statSync(path).mtimeMs);
  }
  return newest;
}

/**
 * True when `<pkgDir>/<marker>` is missing, older than the newest file in `<pkgDir>/src`, or older than any build
 * output in `dependsOnDist` (directories of packages it was built from, relative to `root`).
 */
export function isStale(
  pkgDir: string,
  marker: string,
  dependsOnDist: readonly string[] = [],
  root = "",
): boolean {
  const out = join(pkgDir, marker);
  if (!existsSync(out)) return true;
  const built = statSync(out).mtimeMs;
  if (newestSourceMtime(join(pkgDir, "src")) > built) return true;
  return dependsOnDist.some((d) => newestBuiltMtime(join(root, d)) > built);
}

export default function setup(): void {
  const root = dirname(fileURLToPath(import.meta.url));
  const tsc = resolve(root, "node_modules/typescript/bin/tsc");
  for (const { dir, marker, ...rest } of BUILT_PACKAGES) {
    const pkg = resolve(root, dir);
    const deps = "dependsOnDist" in rest ? rest.dependsOnDist : [];
    if (!isStale(pkg, marker, deps, root)) continue;
    console.log(`[vitest] ${dir}/${marker} is missing or older than its source: building`);
    execFileSync(process.execPath, [tsc, "-p", join(pkg, "tsconfig.json")], {
      cwd: root,
      stdio: "inherit",
    });
    const after = "after" in rest ? rest.after : undefined;
    if (after) execFileSync(process.execPath, [join(pkg, after)], { cwd: pkg, stdio: "inherit" });
  }
}
