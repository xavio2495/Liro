#!/usr/bin/env node
// Run the whole system on your own machine, with no account and no cloud: `pnpm liro:up`, `pnpm liro:status`, `pnpm liro:down`.
//   gateway   http://localhost:8787   files on disk, metadata in SQLite, document access checked against the chain (read only)
//   indexer   http://localhost:8790   follows the Liro contracts on the QoreChain diana testnet (read only), SQLite
//   web       http://localhost:4173   the static web app, if it has been built (pnpm --filter @liro/web build)
// Nothing here sends a chain transaction. Needs Node 24 and `pnpm install` once; about 300 MB of memory in all.
// Data and logs live in .liro-local/ ; `pnpm liro:down` stops everything, `pnpm liro:down --purge` also removes the data.
import { spawn, spawnSync } from "node:child_process";
import {
  createReadStream,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { freemem } from "node:os";
import { join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const DIR = join(ROOT, ".liro-local");
const PIDS = join(DIR, "pids.json");
const GATEWAY = Number(process.env.LIRO_GATEWAY_PORT ?? 8787);
const INDEXER = Number(process.env.LIRO_INDEXER_PORT ?? 8790);
const WEB = Number(process.env.LIRO_WEB_PORT ?? 4173);

// OUR deployed V2 contracts on diana: nothing to deploy. Override to follow your own.
const chain = {
  CHAIN_RPC_URLS: process.env.CHAIN_RPC_URLS ?? "https://evm-testnet.qore.host",
  CHAIN_ID: process.env.CHAIN_ID ?? "9800",
  ROOMS_ADDRESS: process.env.ROOMS_ADDRESS ?? "0xad586c2d03d6e077483e208228511a9c1e0a2c7c",
  ROOMS_CODE_HASHES:
    process.env.ROOMS_CODE_HASHES ??
    "0x5ba947bfa8e26f8a53a1351a0a67d923fee248d8380c4c056b586e6ba20efdd3",
  NETWORK_ID: process.env.NETWORK_ID ?? "qorechain-diana",
  QORE_REST: process.env.QORE_REST ?? "https://api-testnet.qore.host",
};
const indexerChain = {
  START_BLOCK: process.env.START_BLOCK ?? "11146424",
  KEYSTATUS_ADDRESS: process.env.KEYSTATUS_ADDRESS ?? "0x1cd2ff669be522e7594c3bae6a1ea89764bd2500",
  KEYSTATUS_CODE_HASHES:
    process.env.KEYSTATUS_CODE_HASHES ??
    "0x409ac3d1834d2dd15a10f205764f4bbee4ae2dfd22112b6be20ffb7e3e6f109a",
  KEYSTATUS_START_BLOCK: process.env.KEYSTATUS_START_BLOCK ?? "11146406",
};

const say = (s) => process.stdout.write(`${s}\n`);
const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};
const readPids = () => (existsSync(PIDS) ? JSON.parse(readFileSync(PIDS, "utf8")) : {});
const portFree = (port) =>
  new Promise((ok) => {
    const s = createServer();
    s.once("error", () => ok(false));
    s.listen(port, "127.0.0.1", () => s.close(() => ok(true)));
  });
const healthy = async (url) => {
  try {
    return (await fetch(url, { signal: AbortSignal.timeout(1500) })).status < 500;
  } catch {
    return false;
  }
};

function start(name, args, env, logFile) {
  const out = join(DIR, logFile);
  const child = spawn(process.execPath, args, {
    cwd: ROOT,
    env: { ...process.env, NODE_OPTIONS: "--max-old-space-size=384", ...env },
    detached: true,
    stdio: ["ignore", openLog(out), openLog(out)],
  });
  child.unref();
  say(`  ${name} started (pid ${child.pid}), log ${out}`);
  return child.pid;
}

import { openSync } from "node:fs";

const openLog = (f) => openSync(f, "a");

/** The static web build on its own tiny server (no extra dependency). */
function startWeb() {
  const root = join(ROOT, "web", "build");
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    let file = normalize(join(root, decodeURIComponent(url.pathname)));
    if (!file.startsWith(root)) {
      res.writeHead(403).end();
      return;
    }
    if (!existsSync(file) || statSync(file).isDirectory()) {
      const index = join(file, "index.html");
      file = existsSync(index) ? index : join(root, "index.html");
    }
    const type =
      {
        html: "text/html",
        js: "text/javascript",
        css: "text/css",
        json: "application/json",
        svg: "image/svg+xml",
        wasm: "application/wasm",
      }[file.split(".").pop() ?? ""] ?? "application/octet-stream";
    res.writeHead(200, { "content-type": type });
    createReadStream(file).pipe(res);
  });
  server.listen(WEB, "127.0.0.1");
}

function prerequisites() {
  const bad = [];
  const major = Number(process.versions.node.split(".")[0]);
  if (major < 24)
    bad.push(
      `Node 24 or newer is needed (this is ${process.versions.node}): install it from https://nodejs.org`,
    );
  const pm = spawnSync("pnpm", ["--version"], { encoding: "utf8" });
  if (pm.status !== 0)
    bad.push("pnpm is not installed: run  corepack enable  (it ships with Node)");
  if (!existsSync(join(ROOT, "node_modules")))
    bad.push("dependencies are not installed: run  pnpm install  once");
  const freeMb = Math.round(freemem() / 1048576);
  if (freeMb < 600) bad.push(`only ${freeMb} MB of memory is free; the system needs about 300 MB`);
  if (bad.length > 0) {
    for (const b of bad) say(`  ${b}`);
    say("fix the lines above and run again");
    process.exit(1);
  }
  say(
    `ready: Node ${process.versions.node}, about 300 MB of memory (${freeMb} MB free), no docker, no account`,
  );
}

async function up() {
  prerequisites();
  mkdirSync(DIR, { recursive: true });
  const have = readPids();
  if (Object.values(have).some((p) => alive(p))) {
    say("already running: pnpm liro:status");
    return;
  }
  for (const [name, port] of [
    ["gateway", GATEWAY],
    ["indexer", INDEXER],
  ]) {
    if (!(await portFree(port))) {
      say(
        `port ${port} (${name}) is in use: stop what holds it, or set LIRO_${name.toUpperCase()}_PORT`,
      );
      process.exit(1);
    }
  }
  for (const f of ["services/gateway/dist/main.js", "services/indexer/dist/main.js"]) {
    if (!existsSync(join(ROOT, f))) {
      say(
        `${f} is missing: run "pnpm install && pnpm -r --workspace-concurrency=1 build" once (a few minutes)`,
      );
      process.exit(1);
    }
  }
  say("starting (chain access is read only; no transaction is ever sent):");
  const pids = {};
  pids.gateway = start(
    "gateway",
    ["services/gateway/dist/main.js"],
    {
      ...chain,
      LIRO_PROFILE: "dev",
      HOST: "127.0.0.1",
      PORT: String(GATEWAY),
      PUBLIC_BASE_URL: `http://localhost:${GATEWAY}`,
      ALLOWED_ORIGINS: `http://localhost:${WEB}`,
      STORAGE: "fs",
      DATA_DIR: join(DIR, "gateway"),
      ACCESS_POLICY: "chain",
      POW_BITS: "0",
      METRICS_ADDR: `127.0.0.1:${GATEWAY + 2000}`,
    },
    "gateway.log",
  );
  pids.indexer = start(
    "indexer",
    ["services/indexer/dist/main.js"],
    {
      ...chain,
      ...indexerChain,
      LIRO_PROFILE: "dev",
      HOST: "127.0.0.1",
      PORT: String(INDEXER),
      DATA_DIR: join(DIR, "indexer"),
      METRICS_ADDR: `127.0.0.1:${INDEXER + 2000}`,
      POLL_SECONDS: "10",
    },
    "indexer.log",
  );
  if (existsSync(join(ROOT, "web", "build", "index.html"))) {
    // the web app is served by this process; `down` stops it through its own pid
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), "serve-web"], {
      cwd: ROOT,
      detached: true,
      stdio: ["ignore", openLog(join(DIR, "web.log")), openLog(join(DIR, "web.log"))],
    });
    child.unref();
    pids.web = child.pid;
    say(`  web started (pid ${child.pid})`);
  } else
    say(
      '  web: not built (run "pnpm --filter @liro/web build" to serve it here); the gateway and indexer APIs work without it',
    );
  writeFileSync(PIDS, JSON.stringify(pids));
  for (let i = 0; i < 30 && !(await healthy(`http://127.0.0.1:${GATEWAY}/readyz`)); i++)
    await new Promise((r) => setTimeout(r, 500));
  await status();
}

async function status() {
  const pids = readPids();
  const rows = [
    ["gateway", pids.gateway, `http://127.0.0.1:${GATEWAY}/readyz`, `http://localhost:${GATEWAY}`],
    ["indexer", pids.indexer, `http://127.0.0.1:${INDEXER}/readyz`, `http://localhost:${INDEXER}`],
    ["web", pids.web, `http://127.0.0.1:${WEB}/`, `http://localhost:${WEB}`],
  ];
  for (const [name, pid, probe, url] of rows) {
    const up = pid && alive(pid);
    say(
      `  ${name.padEnd(8)} ${up ? ((await healthy(probe)) ? "up      " : "starting") : "stopped "} ${url}`,
    );
  }
}

function down(purge) {
  const pids = readPids();
  for (const [name, pid] of Object.entries(pids)) {
    if (pid && alive(pid)) {
      try {
        process.kill(-pid, "SIGTERM");
      } catch {
        process.kill(pid, "SIGTERM");
      }
      say(`  ${name} stopped`);
    }
  }
  rmSync(PIDS, { force: true });
  if (purge) {
    rmSync(DIR, { recursive: true, force: true });
    say("  data and logs removed");
  } else say("  data kept in .liro-local/ (pnpm liro:down --purge removes it)");
}

const [cmd, flag] = process.argv.slice(2);
if (cmd === "serve-web") startWeb();
else if (cmd === "up") await up();
else if (cmd === "status") await status();
else if (cmd === "down") down(flag === "--purge");
else
  say(
    "usage: node scripts/liro-local.mjs up | status | down [--purge]   (or: pnpm liro:up, liro:status, liro:down)",
  );
