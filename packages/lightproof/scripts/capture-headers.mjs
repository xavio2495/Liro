// Capture real light blocks (signed header + validator set) from the public diana testnet. READ-ONLY GETs of /commit
// and /validators; nothing is signed or sent.
//
//   node scripts/capture-headers.mjs [--out test/fixtures/diana-headers.json]
//
// Heights: a checkpoint C about half a day behind the tip, twelve blocks after it, then C+1000, C+10000 and a recent one, so the
// header chain can be tested adjacent (C to C+1), skipping (C to C+1000) and over a long span, on real data. For every
// height the validator set of that height AND of the next height is stored: a trusted header's next set is what
// verifies the next hop. This script records data; it trusts none of it.
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const COMET = process.env.COMET_RPC ?? "https://rpc-testnet.qore.host";
const outIdx = process.argv.indexOf("--out");
const OUT =
  outIdx > 0
    ? process.argv[outIdx + 1]
    : join(here, "..", "test", "fixtures", "diana-headers.json");

async function get(path) {
  const r = await fetch(`${COMET}${path}`);
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.json();
}

async function validatorsAt(h) {
  const j = await get(`/validators?height=${h}&per_page=100`);
  if (Number(j.result.total) !== j.result.validators.length)
    throw new Error(`validators at ${h}: more than one page`);
  return j.result.validators;
}

const tip = Number((await get("/status")).result.sync_info.latest_block_height) - 2;
const C = tip - 30000;
const heights = [...Array.from({ length: 13 }, (_, i) => C + i), C + 1000, C + 10000, tip - 20];
const blocks = {};
for (const h of heights) {
  const sh = (await get(`/commit?height=${h}`)).result.signed_header;
  blocks[h] = {
    signedHeader: sh,
    validators: await validatorsAt(h),
    nextValidators: await validatorsAt(h + 1),
  };
  console.error(
    `height ${h}: ${blocks[h].validators.length} validators, ${sh.commit.signatures.length} signatures`,
  );
}
const fixture = {
  note: "Captured read-only from the public diana testnet by scripts/capture-headers.mjs.",
  chainId: blocks[C].signedHeader.header.chain_id,
  capturedAt: new Date().toISOString(),
  checkpoint: C,
  heights,
  blocks,
};
writeFileSync(OUT, `${JSON.stringify(fixture, null, 2)}\n`);
console.error(`wrote ${OUT}`);
