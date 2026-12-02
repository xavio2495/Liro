#!/usr/bin/env node
// Writes the "Honest limitations" list in README.md from web/src/lib/data/limits.ts, the same source the web app's Limits
// page renders, so the two cannot drift. It rewrites ONLY the text between the two marker comments:
//   <!-- limits:start -->  ...  <!-- limits:end -->
// Safe to run again (the result does not change). `--check` writes nothing and exits 1 when README.md differs from the source.
// Needs Node 24 (it reads the TypeScript data file directly).
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const readme = `${root}README.md`;
const START = "<!-- limits:start -->";
const END = "<!-- limits:end -->";

const { LIMITS } = await import(`${root}web/src/lib/data/limits.ts`);

export function render(limits) {
  const items = limits.map((l, i) => {
    let t = `${i + 1}. **${l.title}.** ${l.body}`;
    if (l.when) t += `\n   *Applies when: ${l.when}*`;
    if (l.details)
      t += `\n   <details><summary>Details</summary>\n\n   ${l.details}\n\n   </details>`;
    return t;
  });
  return (
    "Liro makes a room's members and documents unforgeable and attributable. It does not do the following. " +
    `These are the same ${limits.length} items the web app's Limits page shows, taken from one source ` +
    "(`web/src/lib/data/limits.ts`; regenerate this list with `pnpm docs:limits`).\n\n" +
    items.join("\n")
  );
}

const text = readFileSync(readme, "utf8");
const a = text.indexOf(START);
const b = text.indexOf(END);
if (a < 0 || b < a) {
  console.error(
    `README.md needs the two marker comments ${START} and ${END} around the limits list`,
  );
  process.exit(2);
}
const next = `${text.slice(0, a + START.length)}\n${render(LIMITS)}\n${text.slice(b)}`;
if (process.argv.includes("--check")) {
  if (next !== text) {
    console.error(
      "README.md's limits section differs from web/src/lib/data/limits.ts: run `pnpm docs:limits`",
    );
    process.exit(1);
  }
  console.log(`README.md's ${LIMITS.length} limits match limits.ts`);
} else {
  if (next !== text) writeFileSync(readme, next);
  console.log(
    `${LIMITS.length} limits ${next === text ? "already up to date" : "written"} in README.md`,
  );
}
