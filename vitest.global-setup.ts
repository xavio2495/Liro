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
  // the signer's build is tsc and then scripts/bundle.mjs, which writes the marker last
  { dir: "packages/signer", marker: "dist/main.bundle.mjs", after: "scripts/bundle.mjs" },
] as const satisfies readonly { dir: string; marker: string; after?: string }[];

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

/** True when `<pkgDir>/<marker>` is missing or older than the newest file in `<pkgDir>/src`. */
export function isStale(pkgDir: string, marker: string): boolean {
  const out = join(pkgDir, marker);
  if (!existsSync(out)) return true;
  return newestSourceMtime(join(pkgDir, "src")) > statSync(out).mtimeMs;
}

export default function setup(): void {
  const root = dirname(fileURLToPath(import.meta.url));
  const tsc = resolve(root, "node_modules/typescript/bin/tsc");
  for (const { dir, marker, ...rest } of BUILT_PACKAGES) {
    const pkg = resolve(root, dir);
    if (!isStale(pkg, marker)) continue;
    console.log(`[vitest] ${dir}/${marker} is missing or older than its source: building`);
    execFileSync(process.execPath, [tsc, "-p", join(pkg, "tsconfig.json")], {
      cwd: root,
      stdio: "inherit",
    });
    const after = "after" in rest ? rest.after : undefined;
    if (after) execFileSync(process.execPath, [join(pkg, after)], { cwd: pkg, stdio: "inherit" });
  }
}
