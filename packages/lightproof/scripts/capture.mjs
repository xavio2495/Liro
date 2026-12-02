// Capture proof vectors from the public diana testnet. READ-ONLY: GET abci_query / block / commit / validators on the
// CometBFT RPC and one eth_getProof call on the EVM RPC; nothing is signed or sent, no key is involved.
//
//   node scripts/capture.mjs [--out test/fixtures/diana-proofs.json]
//
// All entries are taken at ONE state height H; the app hash they must match is in the header of H + 1, which is
// captured next to them (block header, commit and validators) so that a header verifier can be tested on the same
// real data later. This script does not trust the header: it only records it.
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const COMET = process.env.COMET_RPC ?? "https://rpc-testnet.qore.host";
const EVM = process.env.EVM_RPC ?? "https://evm-testnet.qore.host";
const outIdx = process.argv.indexOf("--out");
const OUT =
  outIdx > 0 ? process.argv[outIdx + 1] : join(here, "..", "test", "fixtures", "diana-proofs.json");

// public, already-deployed facts (see the deployment record)
const ROOMS = "0xad586c2d03d6e077483e208228511a9c1e0a2c7c";
const COUNCIL = "0x9198aa824f59a5db0ed31aacbd522882706067f2";
const DEPLOYER = "0xacf7cf8d774dd0287c76a944a669c44f89321d7f"; // registered a KEM and an ML-DSA key
const DEPLOYER_BECH32 = "qor14nmulrthfhgzslrk49z2v6wyf7yny8tl5mthwu"; // the same account; the pqc accounts store is keyed by it
const NOBODY = "0x00000000000000000000000000000000000000a1"; // never registered anything

const hex = (b) => Buffer.from(b).toString("hex");
const b64 = (s) => Buffer.from(s, "base64");
const cat = (...p) => Buffer.concat(p.map((x) => Buffer.from(x)));
const addr = (a) => Buffer.from(a.slice(2), "hex");

async function get(path) {
  const r = await fetch(`${COMET}${path}`);
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.json();
}

async function abci(store, key, height) {
  const q = new URLSearchParams({
    path: `"/store/${store}/key"`,
    data: `0x${hex(key)}`,
    height: String(height),
    prove: "true",
  });
  const j = await get(`/abci_query?${q}`);
  const r = j.result.response;
  if (r.code !== 0) throw new Error(`abci_query ${store}: code ${r.code} ${r.log}`);
  return {
    via: "abci_query",
    store,
    key: hex(key),
    value: r.value ? hex(b64(r.value)) : null,
    proofs: r.proofOps.ops.map((o) => hex(b64(o.data))),
    opTypes: r.proofOps.ops.map((o) => o.type),
  };
}

async function ethGetProof(address, slotsHex, height) {
  const res = await fetch(EVM, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_getProof",
      params: [address, slotsHex, `0x${height.toString(16)}`],
    }),
  });
  const j = await res.json();
  if (j.error) throw new Error(`eth_getProof: ${JSON.stringify(j.error)}`);
  return j.result;
}

const status = await get("/status");
const H = Number(status.result.sync_info.latest_block_height) - 5;
console.error(`state height ${H}`);

const slot = (n) => Buffer.from(n.toString(16).padStart(64, "0"), "hex");
const entries = [];
const add = (name, e) => entries.push({ name, ...e });

add("code hash of LiroRooms", {
  address: ROOMS,
  ...(await abci("evm", cat([0x04], addr(ROOMS)), H)),
});
add("code hash of LiroCouncil", {
  address: COUNCIL,
  ...(await abci("evm", cat([0x04], addr(COUNCIL)), H)),
});
add("code hash of an address with no code", {
  address: NOBODY,
  ...(await abci("evm", cat([0x04], addr(NOBODY)), H)),
});
add("LiroCouncil slot 0 (owner count)", {
  address: COUNCIL,
  slot: hex(slot(0)),
  ...(await abci("evm", cat([0x02], addr(COUNCIL), slot(0)), H)),
});
add("LiroCouncil slot 2 (threshold)", {
  address: COUNCIL,
  slot: hex(slot(2)),
  ...(await abci("evm", cat([0x02], addr(COUNCIL), slot(2)), H)),
});
add("LiroRooms slot of an unknown room (absent)", {
  address: ROOMS,
  slot: hex(slot(0xdeadbeefn)),
  ...(await abci("evm", cat([0x02], addr(ROOMS), slot(0xdeadbeefn)), H)),
});
add("x/pqc KEM entry of the deployer", {
  address: DEPLOYER,
  ...(await abci("pqc", cat(Buffer.from("pqc/kem/"), addr(DEPLOYER)), H)),
});
add("x/pqc account entry of the deployer", {
  address: DEPLOYER,
  ...(await abci("pqc", cat(Buffer.from("pqc/accounts/"), Buffer.from(DEPLOYER_BECH32)), H)),
});
add("x/pqc KEM entry of an address that never registered (absent)", {
  address: NOBODY,
  ...(await abci("pqc", cat(Buffer.from("pqc/kem/"), addr(NOBODY)), H)),
});

// the same slot through eth_getProof: the EVM RPC returns the same two proofs per slot
const gp = await ethGetProof(COUNCIL, ["0x0", "0x2"], H);
for (const sp of gp.storageProof) {
  const s = slot(BigInt(sp.key));
  entries.push({
    name: `eth_getProof LiroCouncil slot ${BigInt(sp.key)}`,
    via: "eth_getProof",
    store: "evm",
    address: COUNCIL,
    slot: hex(s),
    key: hex(cat([0x02], addr(COUNCIL), s)),
    value: BigInt(sp.value) === 0n ? null : hex(slot(BigInt(sp.value))),
    proofs: sp.proof.map((p) => p.replace(/^0x/, "")),
  });
}

const next = H + 1;
const block = (await get(`/block?height=${next}`)).result.block.header;
const commit = (await get(`/commit?height=${next}`)).result.signed_header;
const validators = (await get(`/validators?height=${next}&per_page=100`)).result;

const fixture = {
  note: "Captured read-only from the public diana testnet by scripts/capture.mjs. State height H; the app hash is in header H + 1.",
  chainId: block.chain_id,
  capturedAt: new Date().toISOString(),
  stateHeight: H,
  header: {
    height: next,
    chainId: block.chain_id,
    appHash: block.app_hash.toLowerCase(),
    blockHeader: block,
    commit,
    validators,
  },
  entries,
};
writeFileSync(OUT, `${JSON.stringify(fixture, null, 2)}\n`);
console.error(`wrote ${OUT}: ${entries.length} entries`);
