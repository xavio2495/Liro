// Is the contract on the chain the one this commit builds? Read-only (eth_getCode, eth_getTransactionByHash).
//   1. the deploy tx input must equal the freshly built creation bytecode, byte for byte (constructor args are empty);
//   2. the on-chain runtime code must equal the built runtime code except in the `immutable` slots (the owner);
//   3. keccak256 of the on-chain runtime code must equal the pinned code hash.
// Run after `forge build`. Defaults are the shipped testnet deployment; override for another one.
//   LIRO_EVM_RPC, LIRO_CONTRACT, LIRO_DEPLOY_TX, LIRO_CODEHASH, LIRO_ARTIFACT
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const env = (k, d) => process.env[k] || d;
const rpc = env("LIRO_EVM_RPC", "https://evm-testnet.qore.host");
const contract = env("LIRO_CONTRACT", "0x201182cf11d32f379ad340202b4130b1cd12dea0");
const deployTx = env(
  "LIRO_DEPLOY_TX",
  "0xbcdefa32a595ea9e670158a7ffd6e661c254c97309c54ae6ca29ea05bbfb3ea4",
);
const pinned = env(
  "LIRO_CODEHASH",
  "0x6deea3c07a31766623ca578b9a0a10a614b5ecdecf37e337e126dfa7d9e8619c",
).toLowerCase();
const artifactPath = env(
  "LIRO_ARTIFACT",
  join(root, "contracts/out/LiroDataRoom.sol/LiroDataRoom.json"),
);

async function call(method, params) {
  const res = await fetch(rpc, {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": "liro-ci" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`${method}: HTTP ${res.status}`);
  const j = await res.json();
  if (j.error || j.result === undefined || j.result === null)
    throw new Error(`${method}: ${JSON.stringify(j.error ?? "no result")}`);
  return j.result;
}
const bytes = (hex) => Buffer.from(hex.replace(/^0x/, ""), "hex");

// keccak256 from the workspace's own dependency (viem), resolved from the signer package
const requireFromSigner = createRequire(join(root, "packages/signer/package.json"));
const { keccak256 } = await import(requireFromSigner.resolve("viem"));

const art = JSON.parse(readFileSync(artifactPath, "utf8"));
const builtCreate = bytes(art.bytecode.object);
const builtRuntime = bytes(art.deployedBytecode.object);
const slots = Object.values(art.deployedBytecode.immutableReferences ?? {}).flat();

const failures = [];
const tx = await call("eth_getTransactionByHash", [deployTx]);
if (!bytes(tx.input).equals(builtCreate))
  failures.push(
    `deploy tx input (${bytes(tx.input).length} B) differs from the built creation bytecode (${builtCreate.length} B)`,
  );

const onchainHex = await call("eth_getCode", [contract, "latest"]);
const onchain = bytes(onchainHex);
if (onchain.length !== builtRuntime.length)
  failures.push(`runtime length ${onchain.length} != built ${builtRuntime.length}`);
else {
  const masked = new Set(
    slots.flatMap((s) => Array.from({ length: s.length }, (_, i) => s.start + i)),
  );
  const diff = [];
  for (let i = 0; i < onchain.length; i++)
    if (onchain[i] !== builtRuntime[i] && !masked.has(i)) diff.push(i);
  if (diff.length)
    failures.push(
      `runtime differs outside the immutable slots at ${diff.length} byte(s), first at ${diff[0]}`,
    );
}
const hash = keccak256(onchainHex);
if (hash.toLowerCase() !== pinned)
  failures.push(`on-chain code hash ${hash} is not the pinned ${pinned}`);

console.log(
  `contract ${contract}\n  creation ${builtCreate.length} B, runtime ${builtRuntime.length} B, immutable bytes ${slots.reduce((a, s) => a + s.length, 0)}\n  code hash ${hash}`,
);
if (failures.length) {
  for (const f of failures) console.error(`deployed-code: ${f}`);
  process.exit(1);
}
console.log("deployed-code: ok (the chain runs what this commit builds)");
