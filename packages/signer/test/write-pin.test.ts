import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import type { Network } from "../src/config.js";
import { SignerError } from "../src/config.js";
import { DEFAULT_CODE_HASH, DEFAULT_CONTRACT } from "../src/evm.js";
import type { Identity } from "../src/keys.js";
import {
  type CallPlan,
  recordAccessCall,
  resolveWriteTarget,
  runWrite,
  type WriteDeps,
} from "../src/txs.js";

const FOREIGN = "0x9C2F20329750c16B215bDc50455d320De2a7Ba1c";
const PIN = `0x${"ab".repeat(32)}`;
const NET: Network = {
  chainId: "qorechain-diana",
  rest: "https://rest.invalid",
  rpc: "https://rpc.invalid",
  evmRpc: "https://evm.invalid",
};
const ID = { address: "qor1x", evmAddress: "0x1" } as unknown as Identity;
const CALL = recordAccessCall(`0x${"d0".repeat(32)}`);
const code = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("resolveWriteTarget: a write names its contract and its pin before any network call", () => {
  it("the shipped contract carries the built-in pin", () => {
    const t = resolveWriteTarget({}, { LIRO_DATAROOM_ADDRESS: DEFAULT_CONTRACT });
    expect(t.contract.toLowerCase()).toBe(DEFAULT_CONTRACT);
    expect(t.pin).toBe(DEFAULT_CODE_HASH);
  });

  it("writes never guess: no --contract and no LIRO_DATAROOM_ADDRESS is an error", () => {
    expect(code(() => resolveWriteTarget({}, {}))).toBe("NO_CONTRACT");
  });

  it("a foreign contract without --expect-codehash is refused, from the flag AND from the environment", () => {
    expect(code(() => resolveWriteTarget({ contract: FOREIGN }, {}))).toBe("INVALID_ARGUMENT");
    expect(code(() => resolveWriteTarget({}, { LIRO_DATAROOM_ADDRESS: FOREIGN }))).toBe(
      "INVALID_ARGUMENT",
    );
  });

  it("a foreign contract with a well-formed pin is accepted, and --contract beats the environment", () => {
    const t = resolveWriteTarget(
      { contract: FOREIGN, expectCodeHash: PIN.toUpperCase().replace("0X", "0x") },
      { LIRO_DATAROOM_ADDRESS: DEFAULT_CONTRACT },
    );
    expect(t.contract).toBe(FOREIGN);
    expect(t.pin).toBe(PIN);
  });

  it("malformed addresses and pins are usage errors", () => {
    expect(code(() => resolveWriteTarget({ contract: "0x1234", expectCodeHash: PIN }, {}))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(code(() => resolveWriteTarget({ contract: FOREIGN, expectCodeHash: "0x12" }, {}))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(code(() => resolveWriteTarget({}, { LIRO_DATAROOM_ADDRESS: "not an address" }))).toBe(
      "INVALID_ARGUMENT",
    );
  });
});

describe("runWrite: the pin is checked BEFORE anything is planned or sent", () => {
  const plan: CallPlan = {
    contract: FOREIGN as `0x${string}`,
    caller: "0x1",
    functionName: "recordAccess",
    summary: {},
    data: "0x",
    gasLimit: 100_000n,
    gasSource: "estimated",
    fees: { mode: "legacy", maxPriceWei: 1n, expectedPriceWei: 1n },
    gasPriceWei: 1n,
    expectedFeeUqor: 1n,
    windowCostUqor: 1n,
    window: {
      ok: true,
      problems: [],
      live: true,
      remainingBlocks: "1",
      remainingTxs: "1",
      remainingValue: "1",
      allowedTargets: [],
    },
  };
  const deps = (over: Partial<WriteDeps> = {}) => {
    const d = {
      assertCodeHash: vi.fn(async (_n: Network, a: string) => ({ contract: a, codeHash: PIN })),
      planCall: vi.fn(async () => plan),
      sendCall: vi.fn(async () => ({ txHash: "0xaa", block: "1", gasUsed: "2", events: [] })),
      ...over,
    };
    return d as unknown as WriteDeps & typeof d;
  };
  const target = { contract: FOREIGN as `0x${string}`, pin: PIN, feeMode: "legacy" as const };

  it("a code-hash mismatch aborts: nothing planned, nothing signed, nothing sent", async () => {
    const d = deps({
      assertCodeHash: vi.fn(async () => {
        throw new SignerError("CODEHASH_MISMATCH", "wrong code");
      }) as unknown as WriteDeps["assertCodeHash"],
    });
    await expect(runWrite(NET, ID, target, CALL, true, d)).rejects.toMatchObject({
      code: "CODEHASH_MISMATCH",
    });
    expect(d.planCall).not.toHaveBeenCalled();
    expect(d.sendCall).not.toHaveBeenCalled();
  });

  it("the pin it checks is the one the target carries", async () => {
    const d = deps();
    await runWrite(NET, ID, target, CALL, false, d);
    expect(d.assertCodeHash).toHaveBeenCalledWith(NET, FOREIGN, PIN);
  });

  it("a dry run plans but never sends, and reports the pinned code hash", async () => {
    const d = deps();
    const out = (await runWrite(NET, ID, target, CALL, false, d)) as Record<string, unknown>;
    expect(d.planCall).toHaveBeenCalledOnce();
    expect(d.sendCall).not.toHaveBeenCalled();
    expect(out).toMatchObject({ dryRun: true, broadcast: false, pinnedCodeHash: PIN });
  });

  it("--broadcast sends exactly once, after pin and plan", async () => {
    const d = deps();
    const out = (await runWrite(NET, ID, target, CALL, true, d)) as Record<string, unknown>;
    expect(d.sendCall).toHaveBeenCalledOnce();
    expect(out.txHash).toBe("0xaa");
    expect(out.dryRun).toBeUndefined();
    const order = [d.assertCodeHash, d.planCall, d.sendCall].map(
      (f) => f.mock.invocationCallOrder[0] as number,
    );
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });
});

// The built CLI against an unreachable network: the pin is a usage error and must fail before any request.
const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));

// The global setup (vitest.global-setup.ts) builds this when it is missing or older than the source, so a missing
// or stale build fails here instead of letting the CLI-level tests below skip or run old code.
it("the built CLI exists for the CLI-level tests", () => {
  expect(existsSync(CLI), `${CLI} is missing: run pnpm build`).toBe(true);
});
const runCli = (argv: string[], env: Record<string, string> = {}) =>
  spawnSync(process.execPath, [CLI, ...argv], {
    env: {
      PATH: process.env.PATH ?? "",
      QORE_REST: "https://127.0.0.1:1",
      QORE_RPC: "https://127.0.0.1:1",
      QORE_EVM_RPC: "https://127.0.0.1:1",
      ...env,
    },
    encoding: "utf8",
    timeout: 30_000,
  });

describe("the built CLI refuses an unpinned contract for every write", () => {
  const DOC = `0x${"d0".repeat(32)}`;
  const TO = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
  const writes: string[][] = [
    ["grant", "--doc", DOC, "--to", TO, "--expiry", "0"],
    ["revoke", "--doc", DOC, "--to", TO],
    ["record-access", "--doc", DOC],
  ];
  for (const argv of writes) {
    it(`${argv[0]} --contract <foreign> without --expect-codehash fails before the network`, () => {
      const r = runCli([...argv, "--contract", FOREIGN, "--broadcast"]);
      expect(r.status).not.toBe(0);
      expect(r.stderr).toMatch(/not the default contract; pass --expect-codehash/);
    });
    it(`${argv[0]} with a foreign LIRO_DATAROOM_ADDRESS and no pin fails before the network`, () => {
      const r = runCli([...argv, "--broadcast"], { LIRO_DATAROOM_ADDRESS: FOREIGN });
      expect(r.status).not.toBe(0);
      expect(r.stderr).toMatch(/not the default contract; pass --expect-codehash/);
    });
  }
});
