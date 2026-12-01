// Fails when a build output exceeds scripts/ci/budgets.json. Run after `pnpm build`.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const b = JSON.parse(readFileSync(join(root, "scripts/ci/budgets.json"), "utf8"));

function jsFiles(dir) {
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...jsFiles(p));
    else if (e.name.endsWith(".js")) out.push(p);
  }
  return out;
}

const rows = [];
let failed = false;
const check = (name, value, max) => {
  const ok = value <= max;
  failed ||= !ok;
  rows.push(
    `${ok ? "ok  " : "FAIL"} ${name.padEnd(34)} ${String(value).padStart(10)} / ${String(max).padStart(10)}`,
  );
};

const siteDir = join(root, b.siteBuildDir);
const files = jsFiles(siteDir);
if (files.length === 0) throw new Error(`no .js files under ${siteDir}: build the site first`);
const sizes = files.map((f) => gzipSync(readFileSync(f), { level: 9 }).length);
check(
  "site js gzip total",
  sizes.reduce((a, c) => a + c, 0),
  b.siteJsGzipTotalMax,
);
check("site js gzip largest chunk", Math.max(...sizes), b.siteJsGzipLargestChunkMax);
check("signer bundle bytes", statSync(join(root, b.signerBundle)).size, b.signerBundleBytesMax);

console.log(rows.join("\n"));
if (failed) process.exit(1);
