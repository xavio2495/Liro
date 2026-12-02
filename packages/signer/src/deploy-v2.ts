import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import {
  type ContractDescriptor,
  CREATION_CODE_SHA256,
  DEPLOY_DESCRIPTORS,
  liroCouncilAbi,
  liroKeyStatusAbi,
  liroRoomsAbi,
  type ReadBack,
  RUNTIME_CODE_HASHES,
} from "@liro/abi";
import { type Abi, encodeDeployData, getAddress, type Hex, isAddress, keccak256 } from "viem";
import { type Network, SignerError } from "./config.js";
import { assertDeployWindow, type DeployPlan, hasCode, planDeploy, sendDeploy } from "./evm.js";
import { READ_LIMITS, readJsonBounded } from "./files.js";
import type { FeeMode } from "./gas.js";
import type { Identity } from "./keys.js";
import { v2Addresses } from "./v2-addresses.js";

/**
 * Deploying the three V2 contracts (SPEC-CONTRACT-V2 §6). Everything that decides WHAT is deployed lives here and is pure:
 * which artifact, which constructor arguments, how big the code is, and what a fresh contract must say about itself
 * before it is trusted. The sending itself reuses the V1 planner and window check (evm.ts). A deployment is only ever a
 * dry run unless the caller broadcasts, and a broadcast needs the operator's go-ahead outside this program.
 */
export type V2Name = ContractDescriptor["name"];
export const V2_NAMES: readonly V2Name[] = ["LiroRooms", "LiroKeyStatus", "LiroCouncil"];
/** EIP-170: the largest runtime code the chain accepts */
export const MAX_RUNTIME_BYTES = 24_576;
const REPO_ROOT = fileURLToPath(new URL("../../../", import.meta.url));

export function descriptorFor(name: string): ContractDescriptor {
  const d = DEPLOY_DESCRIPTORS.find((x) => x.name === name);
  if (!d) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `--contract must be one of ${V2_NAMES.join(", ")} (got ${JSON.stringify(name)})`,
    );
  }
  return d;
}

export interface CouncilArgs {
  owners: string[];
  threshold: number;
  /** seconds */
  delay: bigint;
}

/** `--owners 0xa,0xb --threshold 2 --delay 172800`: nothing is guessed, nothing has a default. */
export function parseCouncilArgs(o: {
  owners?: string;
  threshold?: string;
  delay?: string;
}): CouncilArgs {
  if (!o.owners || !o.threshold || o.delay === undefined) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "a LiroCouncil needs --owners <0x…,0x…> --threshold <k> --delay <seconds>: there are no defaults for who controls a room",
    );
  }
  const owners = o.owners.split(",").map((s) => s.trim());
  if (
    owners.length === 0 ||
    owners.length > 16 ||
    owners.some((a) => !isAddress(a, { strict: true }))
  ) {
    throw new SignerError("INVALID_ARGUMENT", "--owners must be 1 to 16 distinct 0x addresses");
  }
  const checksummed = owners.map((a) => getAddress(a.toLowerCase()));
  if (new Set(checksummed.map((a) => a.toLowerCase())).size !== checksummed.length) {
    throw new SignerError("INVALID_ARGUMENT", "--owners lists an address twice");
  }
  if (checksummed.some((a) => /^0x0{40}$/.test(a))) {
    throw new SignerError("INVALID_ARGUMENT", "the zero address cannot own a council");
  }
  if (!/^\d+$/.test(o.threshold) || !/^\d+$/.test(o.delay)) {
    throw new SignerError("INVALID_ARGUMENT", "--threshold and --delay are whole numbers");
  }
  const threshold = Number(o.threshold);
  const delay = BigInt(o.delay);
  if (threshold < 1 || threshold > checksummed.length) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "--threshold must be between 1 and the number of owners",
    );
  }
  if (delay > 7n * 86_400n) {
    throw new SignerError("INVALID_ARGUMENT", "--delay is at most 7 days (604800 seconds)");
  }
  return { owners: checksummed, threshold, delay };
}

export interface V2Build {
  descriptor: ContractDescriptor;
  /** creation code followed by the encoded constructor arguments: what the deploy transaction carries */
  data: Hex;
  ctorArgs: unknown[];
  creationSha256: string;
  /** keccak256 of the runtime code the artifact says will be deployed (compared with the chain afterwards) */
  runtimeCodeHash: Hex;
  runtimeBytes: number;
}

interface Artifact {
  bytecode?: { object?: string };
  deployedBytecode?: { object?: string };
}

export function buildV2Deploy(
  name: string,
  council?: CouncilArgs,
  root: string = REPO_ROOT,
): V2Build {
  const descriptor = descriptorFor(name);
  const path = `${root}${descriptor.artifactPath}`;
  let art: Artifact;
  try {
    art = readJsonBounded(path, READ_LIMITS.artifact, "contract artifact") as Artifact;
  } catch {
    throw new SignerError("NO_ARTIFACT", `cannot read ${path}; build the V2 contracts first`);
  }
  const creation = art.bytecode?.object;
  const runtime = art.deployedBytecode?.object;
  if (
    !creation ||
    !runtime ||
    !/^0x[0-9a-fA-F]+$/.test(creation) ||
    !/^0x[0-9a-fA-F]+$/.test(runtime)
  ) {
    throw new SignerError("NO_ARTIFACT", `${path} has no creation or runtime bytecode`);
  }
  const runtimeBytes = (runtime.length - 2) / 2;
  if (runtimeBytes > MAX_RUNTIME_BYTES) {
    throw new SignerError(
      "CODE_TOO_LARGE",
      `${descriptor.name} runtime code is ${runtimeBytes} bytes, above the ${MAX_RUNTIME_BYTES} the chain accepts`,
    );
  }
  let ctorArgs: unknown[] = [];
  if (descriptor.name === "LiroCouncil") {
    if (!council) {
      throw new SignerError(
        "INVALID_ARGUMENT",
        "LiroCouncil needs --owners, --threshold and --delay",
      );
    }
    ctorArgs = [council.owners, BigInt(council.threshold), council.delay];
  } else if (council) {
    throw new SignerError("INVALID_ARGUMENT", `${descriptor.name} takes no constructor arguments`);
  }
  // only the council takes constructor arguments (the other two contracts are configured by nothing)
  const data =
    council && descriptor.name === "LiroCouncil"
      ? encodeDeployData({
          abi: liroCouncilAbi,
          bytecode: creation as Hex,
          args: [council.owners as Hex[], BigInt(council.threshold), council.delay],
        })
      : (creation as Hex);
  return {
    descriptor,
    data,
    ctorArgs,
    // the hash of the creation code BYTES, the form the ABI package pins (constructor arguments are not part of it)
    creationSha256: createHash("sha256")
      .update(Buffer.from(creation.slice(2), "hex"))
      .digest("hex"),
    runtimeCodeHash: keccak256(runtime as Hex),
    runtimeBytes,
  };
}

const isIntLike = (v: unknown): v is number | bigint =>
  typeof v === "bigint" || Number.isSafeInteger(v);

/** Structural equality for read-backs: integers compare as integers, addresses ignore case, arrays element by element. */
export function sameValue(a: unknown, b: unknown): boolean {
  if (isIntLike(a) && isIntLike(b)) return BigInt(a) === BigInt(b);
  if (typeof a === "string" && typeof b === "string") {
    return /^0x[0-9a-fA-F]{40}$/.test(a) ? a.toLowerCase() === b.toLowerCase() : a === b;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((x, i) => sameValue(x, b[i]));
  }
  return false;
}

export interface ReadBackResult {
  fn: string;
  ok: boolean;
  expected: string;
  got: string;
}

const show = (v: unknown): string =>
  JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x));

/** Ask the fresh contract what its descriptor says it must answer; any difference means it is not what was built. */
export async function checkReadBacks(
  descriptor: ContractDescriptor,
  ctorArgs: readonly unknown[],
  read: (fn: string, args: readonly unknown[]) => Promise<unknown>,
): Promise<{ ok: boolean; results: ReadBackResult[] }> {
  const results: ReadBackResult[] = [];
  for (const rb of descriptor.readBacks as readonly ReadBack[]) {
    const expected = "ctorArg" in rb.expect ? ctorArgs[rb.expect.ctorArg] : rb.expect.value;
    let got: unknown;
    try {
      got = await read(rb.fn, rb.args);
    } catch (err) {
      results.push({
        fn: rb.fn,
        ok: false,
        expected: show(expected),
        got: `error: ${err instanceof Error ? err.message : "failed"}`,
      });
      continue;
    }
    results.push({
      fn: rb.fn,
      ok: sameValue(got, expected),
      expected: show(expected),
      got: show(got),
    });
  }
  return { ok: results.every((r) => r.ok), results };
}

/** After a deploy: the code at the address is the artifact's runtime code and every read-back agrees. */
export async function verifyDeployed(
  build: V2Build,
  chainCode: Hex | undefined,
  read: (fn: string, args: readonly unknown[]) => Promise<unknown>,
): Promise<{ codeHash: Hex; readBacks: ReadBackResult[] }> {
  if (!chainCode || chainCode === "0x") {
    throw new SignerError("DEPLOY_UNVERIFIED", "the address holds no code after the deploy");
  }
  const codeHash = keccak256(chainCode);
  if (codeHash !== build.runtimeCodeHash) {
    throw new SignerError(
      "DEPLOY_UNVERIFIED",
      `the deployed code (${codeHash}) is not the artifact's runtime code (${build.runtimeCodeHash})`,
    );
  }
  const rb = await checkReadBacks(build.descriptor, build.ctorArgs, read);
  if (!rb.ok) {
    const bad = rb.results
      .filter((r) => !r.ok)
      .map((r) => `${r.fn}: expected ${r.expected}, got ${r.got}`);
    throw new SignerError(
      "DEPLOY_UNVERIFIED",
      `the fresh contract disagrees with its descriptor: ${bad.join("; ")}`,
    );
  }
  return { codeHash, readBacks: rb.results };
}

const ABIS = {
  LiroRooms: liroRoomsAbi,
  LiroKeyStatus: liroKeyStatusAbi,
  LiroCouncil: liroCouncilAbi,
} as const;

/** The singletons have one address per network; the council is deployed once per team. */
const SINGLETON_ENV: Partial<Record<V2Name, string>> = {
  LiroRooms: "LIRO_ROOMS_ADDRESS",
  LiroKeyStatus: "LIRO_KEY_STATUS_ADDRESS",
};

export interface DeployOutcome {
  txHash: string;
  contractAddress: string;
  gasUsed: string;
  block: string;
  effectiveGasPriceWei: string;
  /** the runtime code found at the new address */
  code: Hex | undefined;
  /** a read-only call against the new contract */
  read: (fn: string, args: readonly unknown[]) => Promise<unknown>;
}

export interface DeployV2Options {
  net: Network;
  id: Identity;
  name: string;
  council?: CouncilArgs;
  live: boolean;
  force: boolean;
  feeMode: FeeMode;
  env?: NodeJS.ProcessEnv;
}

export interface DeployV2Deps {
  plan?: typeof planDeploy;
  window?: typeof assertDeployWindow;
  hasCode?: (net: Network, address: string) => Promise<boolean>;
  /**
   * The pinned runtime code hashes the build must equal. Default: the ABI package's table, whenever the artifacts are the
   * repository's own; a caller that injects another `root` (tests) gets no pin check unless it passes its own table.
   */
  pins?: Readonly<Record<string, string>>;
  /** the pinned sha256 of the creation code (what the transaction carries); same default and injection rule as `pins` */
  creationPins?: Readonly<Record<string, string>>;
  send?: (
    net: Network,
    id: Identity,
    data: Hex,
    plan: DeployPlan,
    build: V2Build,
  ) => Promise<DeployOutcome>;
  root?: string;
}

async function sendAndRead(
  net: Network,
  id: Identity,
  data: Hex,
  plan: DeployPlan,
  build: V2Build,
): Promise<DeployOutcome> {
  const sent = await sendDeploy(net, id, data, plan);
  const { hash, receipt } = sent;
  const address = receipt.contractAddress;
  const abi = ABIS[build.descriptor.name];
  return {
    txHash: hash,
    contractAddress: address,
    gasUsed: receipt.gasUsed.toString(),
    block: receipt.blockNumber.toString(),
    effectiveGasPriceWei: receipt.effectiveGasPrice.toString(),
    code: await sent.getCode(address),
    read: (fn, args) => sent.read(address, abi as unknown as Abi, fn, args),
  };
}

/**
 * Plan a V2 deployment and, only when `live`, perform it and verify it. The dry run is the default and changes nothing.
 * A deployment is verified or it is reported as failed: the code at the new address must be exactly the artifact's runtime
 * code, and every read-back of the descriptor must agree (an address that answers wrongly is never handed out).
 */
export async function deployV2(o: DeployV2Options, d: DeployV2Deps = {}) {
  const build = buildV2Deploy(o.name, o.council, d.root);
  // the hash is computed from the artifact that is about to be deployed, so on its own it would pass a tampered build:
  // compare it with the hash pinned in a commit (the ABI package regenerates the pins with every contract change)
  // asking for pin checking in any form (the real artifacts, or a runtime pin table) turns the creation pin on too
  const creationPins =
    d.creationPins ??
    (d.root === undefined || d.pins !== undefined ? CREATION_CODE_SHA256 : undefined);
  const creationPin = creationPins?.[build.descriptor.name]?.toLowerCase();
  if (creationPins && creationPin !== build.creationSha256.toLowerCase()) {
    // the transaction carries the CREATION code: a changed constructor can write any storage while the runtime code
    // still matches its pin, so this is checked on its own
    throw new SignerError(
      "CODE_NOT_PINNED",
      `the ${build.descriptor.name} artifact's creation code (sha256 ${build.creationSha256}) is not the pinned build (${creationPin ?? "no pin"}): it was built from different source, or it was changed. Rebuild with forge build --force from the committed source and check the pins (pnpm --filter @liro/abi gen:check)`,
    );
  }
  const pins = d.pins ?? (d.root === undefined ? RUNTIME_CODE_HASHES : undefined);
  const pin = pins?.[build.descriptor.name]?.toLowerCase();
  if (pins && pin !== build.runtimeCodeHash.toLowerCase()) {
    throw new SignerError(
      "CODE_NOT_PINNED",
      `the ${build.descriptor.name} artifact's runtime code (${build.runtimeCodeHash}) is not the pinned build (${pin ?? "no pin"}): it was built from different source, or it was changed. Rebuild with forge build --force from the committed source and check the pins (pnpm --filter @liro/abi gen:check)`,
    );
  }
  const plan = await (d.plan ?? planDeploy)(o.net, o.id, build.data, o.feeMode);
  const window = await (d.window ?? assertDeployWindow)(o.net, o.id, plan);
  const envName = SINGLETON_ENV[build.descriptor.name];
  // the singletons already deployed on this network: named by the environment, else pinned in the network profile
  const known = v2Addresses(o.net, o.env ?? process.env);
  const existing =
    build.descriptor.name === "LiroRooms"
      ? known.rooms
      : build.descriptor.name === "LiroKeyStatus"
        ? known.keyStatus
        : undefined;
  const alreadyDeployed = existing ? await (d.hasCode ?? hasCode)(o.net, existing) : false;
  const report = {
    dryRun: !o.live,
    contract: build.descriptor.name,
    sender: o.id.address,
    evmAddress: o.id.evmAddress,
    creationSha256: build.creationSha256,
    runtimeBytes: build.runtimeBytes,
    runtimeCodeHash: build.runtimeCodeHash,
    pinnedRuntimeHash: pin ?? null,
    pinnedCreationSha256: creationPin ?? null,
    ...(o.council
      ? {
          council: {
            owners: o.council.owners,
            threshold: o.council.threshold,
            delaySeconds: o.council.delay.toString(),
          },
        }
      : {}),
    gasLimit: plan.gasLimit.toString(),
    feeMode: plan.fees.mode,
    gasPriceWei: plan.gasPriceWei.toString(),
    expectedFeeUqor: plan.expectedFeeUqor.toString(),
    windowCostUqor: plan.windowCostUqor.toString(),
    windowOk: window.ok,
    windowProblems: window.problems,
    window: window.window,
    ...(envName
      ? {
          alreadyDeployed,
          singletonEnv: envName,
          singletonGuard: existing
            ? "active"
            : `NOT ACTIVE: ${envName} is not set, so a second ${build.descriptor.name} on this network cannot be detected`,
        }
      : {}),
  };
  if (!o.live) return report;
  if (alreadyDeployed && !o.force) {
    throw new SignerError(
      "ALREADY_DEPLOYED",
      `${envName} ${existing} already has code; a second ${build.descriptor.name} would split the network's rooms. Pass --force to deploy anyway.`,
    );
  }
  if (!window.ok) throw new SignerError("WINDOW_NOT_READY", window.problems.join("; "));
  const out = await (d.send ?? sendAndRead)(o.net, o.id, build.data, plan, build);
  let verified: Awaited<ReturnType<typeof verifyDeployed>>;
  try {
    verified = await verifyDeployed(build, out.code, out.read);
  } catch (err) {
    if (err instanceof SignerError && err.code === "DEPLOY_UNVERIFIED") {
      // the gas is spent and a contract exists: say where, so the operator can follow it up and nobody uses it by mistake
      throw new SignerError(
        "DEPLOY_UNVERIFIED",
        `${err.message}. The transaction ${out.txHash} created ${out.contractAddress}; the fee is spent. Do NOT use this address.`,
      );
    }
    throw err;
  }
  return {
    ...report,
    txHash: out.txHash,
    contractAddress: out.contractAddress,
    gasUsed: out.gasUsed,
    block: out.block,
    effectiveGasPriceWei: out.effectiveGasPriceWei,
    codeHash: verified.codeHash,
    readBacks: verified.readBacks,
  };
}
