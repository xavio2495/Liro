// Fails when a build output exceeds scripts/ci/budgets.json. Run after `pnpm build`. (An alternative budgets file may be
// named as the first argument, to try limits without editing the real ones.)
import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const b = JSON.parse(
  readFileSync(process.argv[2] ?? join(root, "scripts/ci/budgets.json"), "utf8"),
);

function filesEnding(dir, ending) {
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...filesEnding(p, ending));
    else if (e.name.endsWith(ending)) out.push(p);
  }
  return out;
}
const gzipSize = (f) => gzipSync(readFileSync(f), { level: 9 }).length;

const sum = (xs) => xs.reduce((a, c) => a + c, 0);
const rows = [];
let failed = false;
const check = (name, value, max) => {
  const ok = value <= max;
  failed ||= !ok;
  rows.push(
    `${ok ? "ok  " : "FAIL"} ${name.padEnd(52)} ${String(value).padStart(10)} / ${String(max).padStart(10)}`,
  );
};

const siteDir = join(root, b.siteBuildDir);
const files = filesEnding(siteDir, ".js");
if (files.length === 0) throw new Error(`no .js files under ${siteDir}: build the site first`);
const sizes = files.map(gzipSize);
check("site js gzip total", sum(sizes), b.siteJsGzipTotalMax);
check("site js gzip largest chunk", Math.max(...sizes), b.siteJsGzipLargestChunkMax);

// What a visitor downloads to open a page: every script its prerendered HTML names. This is what the total is really for;
// the total also counts what is only fetched on a click and what runs in workers.
const pages = filesEnding(siteDir, ".html");
const loads = pages.map((page) => {
  const named = new Set(
    readFileSync(page, "utf8").match(/_app\/immutable\/[A-Za-z0-9_./-]+\.js/g) ?? [],
  );
  return {
    page: relative(siteDir, page),
    scripts: named.size,
    bytes: sum([...named].map((r) => gzipSize(join(siteDir, r)))),
  };
});
const withScripts = loads.filter((l) => l.scripts > 0);
if (withScripts.length === 0)
  throw new Error("no prerendered page names a script: nothing to measure");
const heaviest = withScripts.reduce((a, c) => (c.bytes > a.bytes ? c : a));
check(
  `first load js gzip, heaviest page (${heaviest.page})`,
  heaviest.bytes,
  b.siteFirstLoadJsGzipMax,
);

// Each worker has its own limit, so none can grow quietly inside the total. A worker without a limit, or a limit without a
// worker (renamed or removed), fails: both are decisions.
const workerDir = join(siteDir, "_app/immutable/workers");
const workers = new Map(
  filesEnding(workerDir, ".js").map((f) => [
    basename(f).replace(/-[A-Za-z0-9_-]{8}\.js$/, ""),
    gzipSize(f),
  ]),
);
for (const [name, size] of workers)
  check(`worker js gzip ${name}`, size, b.siteWorkerJsGzipMax[name] ?? 0);
for (const name of Object.keys(b.siteWorkerJsGzipMax)) {
  if (!workers.has(name))
    check(
      `worker js gzip ${name} (not built)`,
      Number.POSITIVE_INFINITY,
      b.siteWorkerJsGzipMax[name],
    );
}
check("signer bundle bytes", statSync(join(root, b.signerBundle)).size, b.signerBundleBytesMax);

console.log(rows.join("\n"));
if (failed) process.exit(1);
