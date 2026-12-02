// Pick a checkpoint for a network and record the evidence for it. READ-ONLY GETs only.
//
//   node scripts/capture-checkpoint.mjs --network diana --rpc https://rpc-testnet.qore.host --rest https://api-testnet.qore.host
//   node scripts/capture-checkpoint.mjs --network vladi --rpc <mainnet rpc> --rest <mainnet rest>
//
// It writes test/fixtures/checkpoints.json (one entry per network, kept when the other is captured) and prints the
// four values to put in the network profile: height, block hash, block time, and the chain id the header carries.
// The checkpoint is the one thing a client takes on trust, so: do not take the hash from one fetch. Run this against
// your own node, or compare the printed hash with a second source you trust (a block explorer, a colleague's node)
// before it goes into a release.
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
if (!network || !RPC)
  throw new Error(
    "usage: --network <diana|vladi> --rpc <cometbft rpc url> [--rest <rest url>] [--back <blocks>]",
  );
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
const all = existsSync(OUT) ? JSON.parse(readFileSync(OUT, "utf8")) : {};
all[network] = entry;
writeFileSync(OUT, `${JSON.stringify(all, null, 2)}\n`);
console.log(
  JSON.stringify(
    {
      network,
      chainId: entry.chainId,
      height,
      hash: entry.hash,
      time: entry.time,
      unbondingSeconds: entry.unbondingSeconds,
    },
    null,
    2,
  ),
);
