import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CREATION_CODE_SHA256, DEPLOY_DESCRIPTORS, RUNTIME_CODE_HASHES } from "@liro/abi";
import { afterAll, describe, expect, it, vi } from "vitest";
import { type Network, SignerError } from "../src/config.js";
import {
  buildV2Deploy,
  checkReadBacks,
  type DeployOutcome,
  deployV2,
  descriptorFor,
  MAX_RUNTIME_BYTES,
  parseCouncilArgs,
  sameValue,
  verifyDeployed,
} from "../src/deploy-v2.js";
import type { Identity } from "../src/keys.js";

const code = async (p: Promise<unknown> | (() => unknown)): Promise<string | undefined> => {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

// a fake repository root with tiny artifacts, so the tests do not depend on a forge build
const root = mkdtempSync(join(tmpdir(), "liro-dv2-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
function artifact(name: string, creation: string, runtime: string) {
  const d = descriptorFor(name);
  const path = join(root, d.artifactPath);
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(
    path,
    JSON.stringify({ bytecode: { object: creation }, deployedBytecode: { object: runtime } }),
  );
}
artifact("LiroRooms", "0x60806040", "0x6080");
artifact("LiroKeyStatus", "0x6080aa", "0x6080bb");
artifact("LiroCouncil", "0x6080cc", "0x6080dd");
const OWNERS = [`0x${"11".repeat(20)}`, `0x${"22".repeat(20)}`, `0x${"33".repeat(20)}`];

describe("parseCouncilArgs: nothing about who controls a room has a default", () => {
  const ok = { owners: OWNERS.join(","), threshold: "2", delay: "172800" };
  it("accepts a complete, sane description", () => {
    const c = parseCouncilArgs(ok);
    expect(c.owners).toHaveLength(3);
    expect(c).toMatchObject({ threshold: 2, delay: 172_800n });
  });
  it("refuses anything missing or out of range", () => {
    const bad = (o: object) => code(() => parseCouncilArgs({ ...ok, ...o }));
    return Promise.all([
      expect(code(() => parseCouncilArgs({}))).resolves.toBe("INVALID_ARGUMENT"),
      expect(bad({ owners: undefined })).resolves.toBe("INVALID_ARGUMENT"),
      expect(bad({ threshold: "0" })).resolves.toBe("INVALID_ARGUMENT"),
      expect(bad({ threshold: "4" })).resolves.toBe("INVALID_ARGUMENT"),
      expect(bad({ threshold: "-1" })).resolves.toBe("INVALID_ARGUMENT"),
      expect(bad({ delay: "604801" })).resolves.toBe("INVALID_ARGUMENT"),
      expect(bad({ delay: undefined })).resolves.toBe("INVALID_ARGUMENT"),
      expect(bad({ owners: `${OWNERS[0]},${OWNERS[0]}` })).resolves.toBe("INVALID_ARGUMENT"),
      expect(bad({ owners: `0x${"00".repeat(20)}` })).resolves.toBe("INVALID_ARGUMENT"),
      expect(bad({ owners: "0x1234" })).resolves.toBe("INVALID_ARGUMENT"),
      expect(
        bad({
          owners: Array.from(
            { length: 17 },
            (_, i) => `0x${(i + 1).toString(16).padStart(40, "0")}`,
          ).join(","),
        }),
      ).resolves.toBe("INVALID_ARGUMENT"),
    ]);
  });
});

describe("buildV2Deploy", () => {
  it("the singletons deploy their creation code unchanged and take no arguments", () => {
    const b = buildV2Deploy("LiroRooms", undefined, `${root}/`);
    expect(b.data).toBe("0x60806040");
    expect(b.runtimeBytes).toBe(2);
    expect(b.creationSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(b.runtimeCodeHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(
      code(() =>
        buildV2Deploy(
          "LiroKeyStatus",
          parseCouncilArgs({ owners: OWNERS[0] as string, threshold: "1", delay: "0" }),
          `${root}/`,
        ),
      ),
    ).resolves.toBe("INVALID_ARGUMENT");
  });
  it("the council appends its encoded constructor arguments and needs them", () => {
    const council = parseCouncilArgs({ owners: OWNERS.join(","), threshold: "2", delay: "172800" });
    const b = buildV2Deploy("LiroCouncil", council, `${root}/`);
    expect(b.data.startsWith("0x6080cc")).toBe(true);
    expect(b.data.length).toBeGreaterThan("0x6080cc".length + 64 * 6);
    expect(b.ctorArgs).toEqual([council.owners, 2n, 172_800n]);
    expect(code(() => buildV2Deploy("LiroCouncil", undefined, `${root}/`))).resolves.toBe(
      "INVALID_ARGUMENT",
    );
  });
  it("refuses an unknown contract, a missing artifact and runtime code above the chain's limit", async () => {
    expect(await code(() => buildV2Deploy("LiroDataRoom"))).toBe("INVALID_ARGUMENT");
    expect(await code(() => buildV2Deploy("LiroRooms", undefined, "/nonexistent/"))).toBe(
      "NO_ARTIFACT",
    );
    artifact("LiroRooms", "0x6080", `0x${"60".repeat(MAX_RUNTIME_BYTES + 1)}`);
    expect(await code(() => buildV2Deploy("LiroRooms", undefined, `${root}/`))).toBe(
      "CODE_TOO_LARGE",
    );
    artifact("LiroRooms", "0x60806040", "0x6080");
  });
  it("the real descriptors name the three contracts the runbook deploys", () => {
    expect(DEPLOY_DESCRIPTORS.map((d) => d.name).sort()).toEqual([
      "LiroCouncil",
      "LiroKeyStatus",
      "LiroRooms",
    ]);
  });
});

describe("read-backs", () => {
  it("compares integers, tuples and addresses the way a chain answers", () => {
    expect(sameValue(2, 2n)).toBe(true);
    expect(sameValue([2, 0], [2n, 0n])).toBe(true);
    expect(
      sameValue(
        ["0xAbC0000000000000000000000000000000000001"],
        ["0xabc0000000000000000000000000000000000001"],
      ),
    ).toBe(true);
    expect(sameValue(256n, 255n)).toBe(false);
    expect(sameValue([1], [1, 2])).toBe(false);
    expect(sameValue("a", 1)).toBe(false);
  });
  it("a fresh council must report the owners, threshold and delay it was built with", async () => {
    const d = descriptorFor("LiroCouncil");
    const args = [OWNERS, 2n, 172_800n];
    const answers: Record<string, unknown> = {
      getOwners: OWNERS,
      threshold: 2n,
      delay: 172_800n,
      MAX_OWNERS: 16n,
    };
    const good = await checkReadBacks(d, args, async (fn) => answers[fn]);
    expect(good.ok).toBe(true);
    const bad = await checkReadBacks(d, args, async (fn) =>
      fn === "threshold" ? 1n : answers[fn],
    );
    expect(bad.ok).toBe(false);
    expect(bad.results.find((r) => !r.ok)).toMatchObject({
      fn: "threshold",
      expected: '"2"',
      got: '"1"',
    });
    const broke = await checkReadBacks(d, args, async () => {
      throw new Error("execution reverted");
    });
    expect(broke.ok).toBe(false);
  });
  it("verifyDeployed: the code must be the artifact's, and the contract must answer as described", async () => {
    const b = buildV2Deploy("LiroKeyStatus", undefined, `${root}/`);
    const answers: Record<string, unknown> = {
      version: [2, 0],
      MAX_BATCH: 256n,
      cardsNotBefore: 0n,
    };
    const read = async (fn: string) => answers[fn];
    const ok = await verifyDeployed(b, "0x6080bb", read);
    expect(ok.codeHash).toBe(b.runtimeCodeHash);
    expect(await code(verifyDeployed(b, "0x6080ee", read))).toBe("DEPLOY_UNVERIFIED");
    expect(await code(verifyDeployed(b, undefined, read))).toBe("DEPLOY_UNVERIFIED");
    expect(await code(verifyDeployed(b, "0x", read))).toBe("DEPLOY_UNVERIFIED");
    expect(
      await code(
        verifyDeployed(b, "0x6080bb", async (fn) => (fn === "MAX_BATCH" ? 1n : answers[fn])),
      ),
    ).toBe("DEPLOY_UNVERIFIED");
  });
});

describe("deployV2: a dry run changes nothing, a broadcast verifies", () => {
  const net = {
    chainId: "qorechain-diana",
    evmChainId: 9800,
    rest: "",
    rpc: "",
    evmRpc: "",
    profile: "diana",
  } as unknown as Network;
  const id = {
    address: `qor1${"a".repeat(38)}`,
    evmAddress: `0x${"ab".repeat(20)}`,
  } as unknown as Identity;
  const plan = {
    gasLimit: 1_000_000n,
    fees: { mode: "eip1559", maxPriceWei: 5n },
    gasPriceWei: 5n,
    expectedFeeUqor: 7n,
    windowCostUqor: 9n,
  };
  const okWindow = { ok: true, problems: [], window: { live: true } };
  const deps = (over: object = {}) => ({
    root: `${root}/`,
    plan: (async () => plan) as never,
    window: (async () => okWindow) as never,
    hasCode: async () => false,
    ...over,
  });
  const base = {
    net,
    id,
    name: "LiroKeyStatus",
    force: false,
    feeMode: "eip1559" as const,
    env: {},
  };
  const outcome = (over: Partial<DeployOutcome> = {}): DeployOutcome => ({
    txHash: "0xabc",
    contractAddress: `0x${"cd".repeat(20)}`,
    gasUsed: "900000",
    block: "12",
    effectiveGasPriceWei: "5",
    code: "0x6080bb",
    read: async (fn) => ({ version: [2, 0], MAX_BATCH: 256n, cardsNotBefore: 0n })[fn],
    ...over,
  });

  it("dry run: reports the plan and never sends", async () => {
    const send = vi.fn();
    const r = await deployV2({ ...base, live: false }, deps({ send }));
    expect(r).toMatchObject({
      dryRun: true,
      contract: "LiroKeyStatus",
      runtimeBytes: 3,
      windowOk: true,
      alreadyDeployed: false,
      singletonEnv: "LIRO_KEY_STATUS_ADDRESS",
    });
    expect(send).not.toHaveBeenCalled();
  });

  it("the artifact must be the pinned build: a different runtime hash is refused before any network call", async () => {
    const plan = vi.fn();
    const send = vi.fn();
    const built = buildV2Deploy("LiroKeyStatus", undefined, `${root}/`);
    const own = built.runtimeCodeHash;
    const creationPins = { LiroKeyStatus: built.creationSha256 };
    const run = (pins: Record<string, string>, cp: Record<string, string> = creationPins) =>
      deployV2({ ...base, live: true }, deps({ plan, send, pins, creationPins: cp }));
    expect(await code(run({ LiroKeyStatus: `0x${"00".repeat(32)}` }))).toBe("CODE_NOT_PINNED");
    expect(await code(run({}))).toBe("CODE_NOT_PINNED"); // no pin at all is not a pass
    // a changed constructor leaves the runtime pin intact: the creation code is pinned on its own
    expect(await code(run({ LiroKeyStatus: own }, { LiroKeyStatus: "00".repeat(32) }))).toBe(
      "CODE_NOT_PINNED",
    );
    expect(await code(run({ LiroKeyStatus: own }, {}))).toBe("CODE_NOT_PINNED");
    expect(plan).not.toHaveBeenCalled();
    expect(send).not.toHaveBeenCalled();
    const r = (await deployV2(
      { ...base, live: false },
      deps({ pins: { LiroKeyStatus: own.toUpperCase().replace("0X", "0x") }, creationPins }),
    )) as Record<string, unknown>;
    expect(r.pinnedRuntimeHash).toBe(own);
    expect(r.pinnedCreationSha256).toBe(built.creationSha256);
  });

  it("the repository's real artifacts equal the pins the ABI package carries", async () => {
    for (const name of ["LiroKeyStatus", "LiroRooms"]) {
      let build: ReturnType<typeof buildV2Deploy>;
      try {
        build = buildV2Deploy(name);
      } catch (e) {
        if (e instanceof SignerError && e.code === "NO_ARTIFACT") continue; // contracts not built here
        throw e;
      }
      expect(build.creationSha256, name).toBe(
        (CREATION_CODE_SHA256 as Record<string, string>)[name]?.toLowerCase(),
      );
      expect(build.runtimeCodeHash, name).toBe(
        (RUNTIME_CODE_HASHES as Record<string, string>)[name]?.toLowerCase(),
      );
    }
  });

  it("says plainly when the singleton guard is not active", async () => {
    // a network with no pinned V2 deployment and no variable: the guard cannot tell, and says so
    const other = { ...base, net: { ...base.net, profile: "vladi" } as never };
    const off = (await deployV2({ ...other, live: false }, deps())) as Record<string, unknown>;
    expect(String(off.singletonGuard)).toMatch(/NOT ACTIVE: LIRO_KEY_STATUS_ADDRESS is not set/);
    // the variable names it...
    const on = (await deployV2(
      { ...other, live: false, env: { LIRO_KEY_STATUS_ADDRESS: `0x${"ee".repeat(20)}` } },
      deps(),
    )) as Record<string, unknown>;
    expect(on.singletonGuard).toBe("active");
    // ...and so does the diana profile, which pins the deployed LiroKeyStatus: a second one is refused by default
    const diana = (await deployV2(
      { ...base, live: false },
      deps({ hasCode: async () => true }),
    )) as Record<string, unknown>;
    expect(diana.singletonGuard).toBe("active");
    expect(diana.alreadyDeployed).toBe(true);
  });

  it("broadcast: sends once and returns the verified code hash and read-backs", async () => {
    const send = vi.fn(async () => outcome());
    const r = (await deployV2({ ...base, live: true }, deps({ send }))) as Record<string, unknown>;
    expect(send).toHaveBeenCalledTimes(1);
    expect(r.contractAddress).toBe(`0x${"cd".repeat(20)}`);
    expect(r.codeHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect((r.readBacks as unknown[]).length).toBe(3);
  });

  it("refuses to send when the window is not ready, or a singleton already exists (unless forced)", async () => {
    const send = vi.fn(async () => outcome());
    const notReady = { ok: false, problems: ["no live window"], window: {} };
    expect(
      await code(
        deployV2({ ...base, live: true }, deps({ send, window: (async () => notReady) as never })),
      ),
    ).toBe("WINDOW_NOT_READY");
    const env = { LIRO_KEY_STATUS_ADDRESS: `0x${"ee".repeat(20)}` };
    expect(
      await code(deployV2({ ...base, live: true, env }, deps({ send, hasCode: async () => true }))),
    ).toBe("ALREADY_DEPLOYED");
    expect(send).not.toHaveBeenCalled();
    await deployV2(
      { ...base, live: true, env, force: true },
      deps({ send, hasCode: async () => true }),
    );
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("a deploy that landed the wrong code, or a contract that answers wrongly, is reported as failed", async () => {
    expect(
      await code(
        deployV2(
          { ...base, live: true },
          deps({ send: async () => outcome({ code: "0x6080ff" }) }),
        ),
      ),
    ).toBe("DEPLOY_UNVERIFIED");
    expect(
      await code(
        deployV2(
          { ...base, live: true },
          deps({ send: async () => outcome({ read: async () => 0n }) }),
        ),
      ),
    ).toBe("DEPLOY_UNVERIFIED");
  });

  it("a council is never deployed without its owners", async () => {
    expect(await code(deployV2({ ...base, name: "LiroCouncil", live: false }, deps()))).toBe(
      "INVALID_ARGUMENT",
    );
    const council = parseCouncilArgs({ owners: OWNERS.join(","), threshold: "2", delay: "172800" });
    const r = await deployV2({ ...base, name: "LiroCouncil", council, live: false }, deps());
    expect(r).toMatchObject({
      contract: "LiroCouncil",
      council: { threshold: 2, delaySeconds: "172800" },
    });
    expect((r as Record<string, unknown>).singletonEnv).toBeUndefined();
  });
});
