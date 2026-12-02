// Capture one transaction with everything needed to prove it: the block's transactions, its results, and the signed
// headers of that block and the next. READ-ONLY GETs (/block, /block_results, /commit, /validators).
//
//   node scripts/capture-tx.mjs --rpc https://rpc-testnet.qore.host --height 11112971 --out test/fixtures/rotation-tx.json
//
// The header of height H commits the transactions (data_hash) and the header of H + 1 commits their results
// (last_results_hash), so both are stored, with the validator sets a chain starting at H + 1 needs.
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const arg = (name) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
};
const RPC = arg("rpc");
const height = Number(arg("height"));
const OUT = arg("out") ?? join(here, "..", "test", "fixtures", "rotation-tx.json");
if (!RPC || !Number.isSafeInteger(height)) {
  console.error("usage: --rpc <cometbft rpc url> --height <h> [--out <file>]");
  process.exit(1);
}
const get = async (path) => {
  const r = await fetch(`${RPC}${path}`);
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return (await r.json()).result;
};
const validators = async (h) => {
  const r = await get(`/validators?height=${h}&per_page=100`);
  if (Number(r.total) !== r.validators.length) throw new Error("more than one page of validators");
  return r.validators;
};

const block = await get(`/block?height=${height}`);
const results = await get(`/block_results?height=${height}`);
const next = await get(`/commit?height=${height + 1}`);
const fixture = {
  note: "Captured read-only by scripts/capture-tx.mjs.",
  chainId: block.block.header.chain_id,
  capturedAt: new Date().toISOString(),
  height,
  txs: block.block.data.txs,
  header: block.block.header,
  blockId: block.block_id,
  txsResults: results.txs_results.map((r) => ({
    code: r.code,
    data: r.data ?? null,
    gas_wanted: r.gas_wanted,
    gas_used: r.gas_used,
  })),
  nextSignedHeader: next.signed_header,
  nextValidators: await validators(height + 1),
  nextNextValidators: await validators(height + 2),
};
writeFileSync(OUT, `${JSON.stringify(fixture, null, 2)}\n`);
console.error(`wrote ${OUT}: ${fixture.txs.length} transactions at ${height}`);
