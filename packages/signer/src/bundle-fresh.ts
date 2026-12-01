import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";

/** Newest modification time (ms) of any .js file under `dir`; 0 when there is none. */
export function newestJs(dir: string): number {
  if (!existsSync(dir)) return 0;
  let newest = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) newest = Math.max(newest, newestJs(path));
    else if (entry.name.endsWith(".js")) newest = Math.max(newest, statSync(path).mtimeMs);
  }
  return newest;
}

/**
 * Is the single-file bundle older than what it was built from? The bundle inlines the signer's own modules AND
 * @liro/envelope, so a plain `tsc` of either (or a rebuilt envelope) leaves it running old code, old safety guards
 * included. Returns the reason, or undefined when it is current. (A bundle is written last, so a normal build
 * always leaves it newer than both.)
 */
export function bundleStaleReason(
  bundleFile: string,
  mainJs: string,
  envelopeDistDir: string,
): string | undefined {
  const built = statSync(bundleFile).mtimeMs;
  // any signer module, not just the entry: a partial rebuild must not go unnoticed (the bundle itself is .mjs, so it is
  // not counted here)
  if (newestJs(dirname(mainJs)) > built) return "the signer was rebuilt after the bundle";
  if (newestJs(envelopeDistDir) > built) return "@liro/envelope was rebuilt after the bundle";
  return undefined;
}
