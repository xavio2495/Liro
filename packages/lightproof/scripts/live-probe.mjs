// A read-only probe of a live network through the whole light-client path. Nothing is signed or sent.
//
//   node packages/lightproof/scripts/live-probe.mjs [--network diana|vladi] [--json]
//
// Needs the packages built (pnpm build). Exit codes: 0 everything proven and as pinned; 1 something proven DIFFERS from
// what we pinned or expect (a contract, a registry key layout, a storage layout: alert); 3 the pinned checkpoint is too
// old to start a chain (refresh it; the freshness check says so earlier); 4 a node did not answer or the headers could
// not be fetched (not an alert about the chain). Lines starting ::error:: / ::warning:: are GitHub Actions annotations.
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : fallback;
};
const network = arg("network", "diana");
const { PROFILES } = await import(
  pathToFileURL(join(here, "..", "..", "envelope", "dist", "profiles.js")).href
);
const { liveProbe } = await import(pathToFileURL(join(here, "..", "dist", "index.js")).href);

const profile = PROFILES[network];
if (!profile?.lightClient || !profile.endpoints.rpc || !profile.endpoints.evmRpc) {
  console.log(`::error::the ${network} profile has no pinned checkpoint or endpoints`);
  process.exit(1);
}
const v2 = profile.deployments.v2;
const expect = { contracts: [], words: [] };
if (v2) {
  expect.contracts = [
    { name: "LiroRooms", address: v2.rooms.address, codeHashes: v2.rooms.codeHashes },
    { name: "LiroKeyStatus", address: v2.keyStatus.address, codeHashes: v2.keyStatus.codeHashes },
    ...(v2.council
      ? [{ name: "LiroCouncil", address: v2.council.address, codeHashes: v2.council.codeHashes }]
      : []),
  ];
  if (v2.council) {
    // the council's own words: owner count (slot 0), threshold (slot 2), delay (slot 3): a layout or ownership change shows
    expect.words = [
      { name: "LiroCouncil owner count", address: v2.council.address, slot: 0n, value: 3n },
      { name: "LiroCouncil threshold", address: v2.council.address, slot: 2n, value: 2n },
      { name: "LiroCouncil delay", address: v2.council.address, slot: 3n, value: 172800n },
    ];
  }
  // the deployer persona registered both keys in the x/pqc registry (public chain state)
  expect.registered = { address: "0xacf7cf8d774dd0287c76a944a669c44f89321d7f", kemKeyBytes: 1568 };
}

const report = await liveProbe({
  chainId: profile.chainId,
  checkpoint: { chainId: profile.chainId, ...profile.lightClient.checkpoint },
  cometRpc: profile.endpoints.rpc,
  evmRpc: profile.endpoints.evmRpc,
  trustingPeriodSeconds: profile.lightClient.trustingPeriodSeconds,
  expect,
});

if (process.argv.includes("--json")) console.log(JSON.stringify(report, null, 2));
else {
  for (const c of report.checks) console.log(`${c.ok ? "ok  " : "FAIL"} ${c.name}: ${c.detail}`);
  if (report.summary) console.log(report.summary);
}
const failed = report.checks.filter((c) => !c.ok);
if (report.status === "changed") {
  console.log(
    `::error::live probe of ${network}: ${failed.map((c) => c.name).join("; ")}. A contract, key layout or storage layout differs from what is pinned.`,
  );
  process.exit(1);
}
if (report.status === "expired") {
  console.log(
    `::error::live probe of ${network}: the pinned checkpoint is too old to start a chain. Refresh it (see check-checkpoints).`,
  );
  process.exit(3);
}
if (report.status === "unreachable") {
  console.log(
    `::warning::live probe of ${network}: a node did not answer (${failed.map((c) => c.detail).join("; ")}).`,
  );
  process.exit(4);
}
console.log(
  `live probe of ${network}: all ${report.checks.length} checks passed at state height ${report.stateHeight}`,
);
