// Fails when Solidity coverage of src/ files is below a floor. Input: an lcov file from `forge coverage --report lcov`.
// Usage: node scripts/ci/coverage-floor.mjs <lcov> [minLinesPct=95] [minBranchesPct=90]
import { readFileSync } from "node:fs";

const [file, minLines = "95", minBranches = "90"] = process.argv.slice(2);
if (!file) throw new Error("usage: coverage-floor.mjs <lcov> [minLines] [minBranches]");
let cur = null;
const t = { LF: 0, LH: 0, BRF: 0, BRH: 0 };
for (const line of readFileSync(file, "utf8").split("\n")) {
  if (line.startsWith("SF:")) cur = line.slice(3);
  else if (cur && /^src\//.test(cur) && /^(LF|LH|BRF|BRH):/.test(line)) {
    const [k, v] = line.split(":");
    t[k] += Number(v);
  } else if (line === "end_of_record") cur = null;
}
const pct = (h, f) => (f === 0 ? 100 : (100 * h) / f);
const lines = pct(t.LH, t.LF);
const branches = pct(t.BRH, t.BRF);
console.log(
  `src/ coverage: lines ${lines.toFixed(2)}% (${t.LH}/${t.LF}), branches ${branches.toFixed(2)}% (${t.BRH}/${t.BRF})`,
);
if (t.LF === 0) throw new Error("no src/ files in the lcov report");
if (lines < Number(minLines) || branches < Number(minBranches)) {
  console.error(`below the floor (lines >= ${minLines}%, branches >= ${minBranches}%)`);
  process.exit(1);
}
