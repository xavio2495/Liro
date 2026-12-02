// Pick a checkpoint for a network and record the evidence for it. READ-ONLY GETs only.
//
//   node scripts/capture-checkpoint.mjs --network diana --rpc https://rpc-testnet.qore.host --rest https://api-testnet.qore.host
//   node scripts/capture-checkpoint.mjs --network vladi --rpc <mainnet rpc> --rest <mainnet rest>
//   ... --compare <second rpc>      ask a second node for the SAME height and refuse to print a pin unless both agree
//   ... --single-source             print a pin from one node only (loudly marked: check the hash by another channel)
//
// It writes test/fixtures/checkpoints.json (one entry per network, kept when the other is captured) and prints the
// four values to put in the network profile: height, block hash, block time, and the chain id the header carries.
// The checkpoint is the one thing a client takes on trust, so it is never taken from one fetch: --compare asks a second
// node for the same height and the pin is printed only when block hash, chain id, app hash and time all agree. The
// public testnet and mainnet endpoints are all run by the same operator today, so for a real second opinion use your
// own node, or a block explorer's hash read by a person (see the release notes in the README).
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const arg = (name) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
};
const network = arg("network");
const RPC = arg("rpc");
const REST = arg("rest");
const BACK = Number(arg("back") ?? 300);
const COMPARE = arg("compare");
const SINGLE = process.argv.includes("--single-source");
if (!network || !RPC) {
  console.error(
    "usage: --network <diana|vladi> --rpc <cometbft rpc url> (--compare <second rpc url> | --single-source) [--rest <rest url>] [--back <blocks>]",
  );
  process.exit(1);
}
if (!COMPARE && !SINGLE) {
  console.error(
    "refusing to pin from one node: pass --compare <second rpc url>, or --single-source to accept that risk",
  );
  process.exit(1);
}
if (COMPARE && new URL(COMPARE).origin === new URL(RPC).origin) {
  console.error("--compare must be a different node than --rpc");
  process.exit(1);
}
const OUT = arg("out") ?? join(here, "..", "test", "fixtures", "checkpoints.json");

async function get(base, path) {
  const r = await fetch(`${base}${path}`);
  if (!r.ok) throw new Error(`${base}${path}: HTTP ${r.status}`);
  return r.json();
}
async function validators(h) {
  const j = await get(RPC, `/validators?height=${h}&per_page=100`);
  if (Number(j.result.total) !== j.result.validators.length)
    throw new Error("more than one page of validators");
  return j.result.validators;
}

const tip = Number((await get(RPC, "/status")).result.sync_info.latest_block_height);
const height = tip - BACK;
const signedHeader = (await get(RPC, `/commit?height=${height}`)).result.signed_header;
const entry = {
  chainId: signedHeader.header.chain_id,
  height,
  hash: signedHeader.commit.block_id.hash.toLowerCase(),
  time: signedHeader.header.time,
  capturedAt: new Date().toISOString(),
  rpc: RPC,
  signedHeader,
  validators: await validators(height),
  nextValidators: await validators(height + 1),
};
if (REST) {
  const p = (await get(REST, "/cosmos/staking/v1beta1/params")).params;
  entry.unbondingSeconds = Number(String(p.unbonding_time).replace(/s$/, ""));
  entry.maxValidators = p.max_validators;
}
let agreement = "single source: NOT cross-checked";
if (COMPARE) {
  const other = (await get(COMPARE, `/commit?height=${height}`)).result.signed_header;
  const mismatches = [];
  const a = signedHeader.header;
  const b = other.header;
  if (other.commit.block_id.hash.toLowerCase() !== entry.hash) mismatches.push("block hash");
  if (b.chain_id !== a.chain_id) mismatches.push("chain id");
  if (b.app_hash !== a.app_hash) mismatches.push("app hash");
  if (b.time !== a.time) mismatches.push("time");
  if (b.height !== a.height) mismatches.push("height");
  if (mismatches.length > 0) {
    console.error(
      `the two nodes DISAGREE about block ${height}: ${mismatches.join(", ")}. No pin printed or written.`,
    );
    process.exit(1);
  }
  agreement = `agreed with ${COMPARE}`;
}
entry.agreement = agreement;
const all = existsSync(OUT) ? JSON.parse(readFileSync(OUT, "utf8")) : {};
all[network] = entry;
writeFileSync(OUT, `${JSON.stringify(all, null, 2)}\n`);
if (!COMPARE)
  console.error(
    "WARNING: SINGLE SOURCE. Check this hash by another channel before it goes into a release.",
  );
console.log(
  JSON.stringify(
    {
      network,
      chainId: entry.chainId,
      height,
      hash: entry.hash,
      time: entry.time,
      unbondingSeconds: entry.unbondingSeconds,
      agreement,
    },
    null,
    2,
  ),
);
