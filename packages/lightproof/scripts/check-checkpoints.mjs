// Is every pinned checkpoint fresh enough to ship? Reads the network profiles (packages/envelope/dist) and the
// freshness rules (packages/lightproof/dist): run `pnpm build` first.
//
//   node packages/lightproof/scripts/check-checkpoints.mjs [--warn-days 7] [--fail-days 10] [--now <ISO time>] [--json]
//
// Exit codes: 0 every pin is fresh, 2 at least one pin is older than --warn-days (refresh soon), 1 at least one is
// older than --fail-days (do not release). Lines starting ::warning:: and ::error:: are GitHub Actions annotations.
// Refresh: node packages/lightproof/scripts/capture-checkpoint.mjs --network <id> --rpc <rpc> --rest <rest> --compare <second rpc>
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : fallback;
};
const { PROFILES } = await import(
  pathToFileURL(join(here, "..", "..", "envelope", "dist", "profiles.js")).href
);
const { checkpointFreshness } = await import(
  pathToFileURL(join(here, "..", "dist", "index.js")).href
);

const now = arg("now") ? Date.parse(arg("now")) : Date.now();
const warnDays = Number(arg("warn-days", "7"));
const failDays = Number(arg("fail-days", "10"));
const ages = checkpointFreshness(PROFILES, now, { warnDays, failDays });

if (process.argv.includes("--json"))
  console.log(JSON.stringify({ warnDays, failDays, ages }, null, 2));
const refresh =
  "refresh with: node packages/lightproof/scripts/capture-checkpoint.mjs --network <id> --rpc <rpc> --rest <rest> --compare <second rpc>";
let code = 0;
for (const a of ages) {
  const line = `checkpoint of ${a.network}: pinned at ${a.pinnedAt}, ${a.ageDays} days old`;
  if (a.status === "stale") {
    console.log(
      `::error::${line}; older than ${failDays} days, a release would ship a pin that clients refuse soon. ${refresh}`,
    );
    code = 1;
  } else if (a.status === "warn") {
    console.log(`::warning::${line}; older than ${warnDays} days. ${refresh}`);
    if (code === 0) code = 2;
  } else if (!process.argv.includes("--json")) {
    console.log(`${line}: ok`);
  }
}
if (ages.length === 0) {
  console.log("::error::no network profile has a pinned checkpoint");
  code = 1;
}
process.exit(code);
