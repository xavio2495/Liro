import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Tests that run the BUILT cli (and anything that imports the envelope's dist) must run against a build of the
 * current source: never against a missing one (the tests would silently skip) or a stale one (a regression in the
 * source would pass because the old build is what ran). Before the suite starts, each package whose newest source
 * file is newer than its build output is rebuilt with tsc; a build error fails the whole run.
 */
export const BUILT_PACKAGES = [
  // order matters: the signer's types come from the envelope's dist
  { dir: "packages/envelope", marker: "dist/index.js" },
  // the V2 contract descriptors and ABIs the signer's deploy command imports (its dist is what the signer resolves)
  { dir: "packages/abi", marker: "dist/index.js" },
  // the light client: the checkpoint freshness script reads its build and the envelope's
  { dir: "packages/lightproof", marker: "dist/index.js" },
  // the shared service library (and its Postgres and in-process test entries) every service and many tests import
  {
    dir: "services/service-kit",
    marker: "dist/index.js",
    dependsOnDist: ["packages/envelope/dist"],
  },
  // the contract view readers the signer's bridge composes into its chain reader
  { dir: "services/chain-reader", marker: "dist/index.js" },
  // libraries and services the suites import by package name: a fresh clone has none of them built
  {
    dir: "services/gateway-client",
    marker: "dist/index.js",
    dependsOnDist: ["packages/envelope/dist"],
  },
  {
    dir: "services/receipt-check",
    marker: "dist/index.js",
    dependsOnDist: ["packages/envelope/dist"],
  },
  {
    dir: "services/gateway",
    marker: "dist/index.js",
    dependsOnDist: ["services/service-kit/dist", "packages/envelope/dist"],
  },
  {
    dir: "services/relay",
    marker: "dist/index.js",
    dependsOnDist: ["services/service-kit/dist", "packages/envelope/dist"],
  },
  {
    dir: "services/sponsor",
    marker: "dist/index.js",
    dependsOnDist: ["services/service-kit/dist", "packages/envelope/dist"],
  },
  {
    dir: "services/indexer",
    marker: "dist/index.js",
    dependsOnDist: ["services/service-kit/dist", "packages/envelope/dist"],
  },
  // the signer's build is tsc and then scripts/bundle.mjs, which writes the marker last
  // (it also inlines the envelope, so a newer envelope build makes it stale)
  {
    dir: "packages/signer",
    marker: "dist/main.bundle.mjs",
    after: "scripts/bundle.mjs",
    dependsOnDist: [
      "packages/envelope/dist",
      "packages/abi/dist",
      "services/chain-reader/dist",
      // the bundle inlines the light client
      "packages/lightproof/dist",
    ],
  },
] as const satisfies readonly {
  dir: string;
  marker: string;
  after?: string;
  dependsOnDist?: readonly string[];
}[];

/** Newest modification time (ms) of any .ts file under `dir`; 0 when there is none. */
export function newestSourceMtime(dir: string): number {
  let newest = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) newest = Math.max(newest, newestSourceMtime(path));
    else if (entry.name.endsWith(".ts")) newest = Math.max(newest, statSync(path).mtimeMs);
  }
  return newest;
}

/** Newest modification time (ms) of any .js file under `dir`; 0 when there is none. */
export function newestBuiltMtime(dir: string): number {
  if (!existsSync(dir)) return 0;
  let newest = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) newest = Math.max(newest, newestBuiltMtime(path));
    else if (entry.name.endsWith(".js")) newest = Math.max(newest, statSync(path).mtimeMs);
  }
  return newest;
}

/**
 * True when `<pkgDir>/<marker>` is missing, older than the newest file in `<pkgDir>/src`, or older than any build
 * output in `dependsOnDist` (directories of packages it was built from, relative to `root`).
 */
export function isStale(
  pkgDir: string,
  marker: string,
  dependsOnDist: readonly string[] = [],
  root = "",
): boolean {
  const out = join(pkgDir, marker);
  if (!existsSync(out)) return true;
  const built = statSync(out).mtimeMs;
  if (newestSourceMtime(join(pkgDir, "src")) > built) return true;
  return dependsOnDist.some((d) => newestBuiltMtime(join(root, d)) > built);
}

/** The contracts whose Foundry artifacts the abi package, its generator and the signer's deploy tests read. */
export const V2_CONTRACTS = ["LiroRooms", "LiroKeyStatus", "LiroCouncil"] as const;

/** The Solidity files the three V2 artifacts above are compiled from. */
export const V2_SOURCES = [
  "LiroRooms.sol",
  "ILiroRooms.sol",
  "LiroKeyStatus.sol",
  "ILiroKeyStatus.sol",
  "LiroCouncil.sol",
] as const;

/** Newest modification time (ms) of any .sol file under `dir`; 0 when there is none. */
export function newestSolidityMtime(dir: string): number {
  if (!existsSync(dir)) return 0;
  let newest = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) newest = Math.max(newest, newestSolidityMtime(path));
    else if (entry.name.endsWith(".sol")) newest = Math.max(newest, statSync(path).mtimeMs);
  }
  return newest;
}

/** Why the V2 artifacts cannot be used as they are, or "" when they can: missing, stripped of code, or older than the source. */
export function artifactProblem(root: string): "" | "missing" | "stale" | "stripped" {
  // only the sources these three contracts are built from count: another contract in src/v2 (an escrow, say) is rebuilt
  // on its own and must not make the unchanged artifacts of these three look stale
  const newestSource = Math.max(
    0,
    ...V2_SOURCES.map((f) => {
      const p = join(root, "contracts/src/v2", f);
      return existsSync(p) ? statSync(p).mtimeMs : 0;
    }),
  );
  for (const name of V2_CONTRACTS) {
    const path = join(root, "contracts/out-v2", `${name}.sol`, `${name}.json`);
    if (!existsSync(path)) return "missing";
    let code: unknown;
    try {
      code = JSON.parse(readFileSync(path, "utf8")).deployedBytecode?.object;
    } catch {
      return "stripped";
    }
    // `forge coverage` rewrites the artifacts without their deployed code
    if (typeof code !== "string" || code.length < 4) return "stripped";
    if (statSync(path).mtimeMs < newestSource) return "stale";
  }
  return "";
}

/**
 * The V2 contract artifacts are build output (not in git). Tests that read them must find current ones: build them
 * here when Foundry is installed (only the contracts in src/v2, so forge-std is not needed), and stop with one clear
 * sentence when it is not. Nothing is skipped.
 */
export function ensureContractArtifacts(root: string): void {
  const problem = artifactProblem(root);
  if (problem === "") return;
  try {
    execFileSync("forge", ["--version"], { stdio: "ignore" });
  } catch {
    throw new Error(
      "These tests need the V2 contract artifacts and Foundry is not installed: install Foundry (https://getfoundry.sh), then run `pnpm build:contracts`.",
    );
  }
  console.log(`[vitest] contracts/out-v2 is ${problem}: building it with forge`);
  try {
    execFileSync(
      "forge",
      [
        "build",
        "--skip",
        "test/**",
        "--skip",
        "script/**",
        ...(problem === "stripped" ? ["--force"] : []),
      ],
      {
        cwd: join(root, "contracts"),
        env: { ...process.env, FOUNDRY_PROFILE: "v2" },
        stdio: "pipe",
      },
    );
  } catch (e) {
    const out = e as { stdout?: Buffer; stderr?: Buffer };
    process.stderr.write(`${out.stdout ?? ""}${out.stderr ?? ""}`);
    throw new Error(
      "The V2 contract build failed (forge output above): fix it, then run `pnpm build:contracts`.",
    );
  }
  const after = artifactProblem(root);
  if (after !== "")
    throw new Error(
      `The V2 contract artifacts are still ${after} after the build: run \`pnpm build:contracts\`.`,
    );
}

export default function setup(): void {
  const root = dirname(fileURLToPath(import.meta.url));
  // the core `pnpm test` (no contract-artifact suites, no Foundry needed) sets this; `pnpm test:all` does not
  if (process.env.LIRO_SKIP_CONTRACT_ARTIFACTS !== "1") ensureContractArtifacts(root);
  const tsc = resolve(root, "node_modules/typescript/bin/tsc");
  for (const { dir, marker, ...rest } of BUILT_PACKAGES) {
    const pkg = resolve(root, dir);
    const deps = "dependsOnDist" in rest ? rest.dependsOnDist : [];
    if (!isStale(pkg, marker, deps, root)) continue;
    console.log(`[vitest] ${dir}/${marker} is missing or older than its source: building`);
    execFileSync(process.execPath, [tsc, "-p", join(pkg, "tsconfig.json")], {
      cwd: root,
      stdio: "inherit",
    });
    const after = "after" in rest ? rest.after : undefined;
    if (after) execFileSync(process.execPath, [join(pkg, after)], { cwd: pkg, stdio: "inherit" });
  }
}
