import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { generateMnemonic } from "@qorechain/sdk";
import { beforeAll, describe, expect, it, vi } from "vitest";
import type { ChainState } from "../src/chain.js";
import { assertStepAllowed, broadcast, buildPlan, dryRun } from "../src/flow.js";
import { deriveIdentity, type Identity } from "../src/keys.js";

// SEC-03: an EVM window the account no longer needs must be closable. These tests NEVER touch a real window: the
// plan is built offline (no network, no key leaves the process) and the CLI runs against an unreachable node.

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NET = {
  chainId: "qorechain-diana",
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  signBytesVersion: "v2" as const,
};
let id: Identity;
beforeAll(async () => {
  id = await deriveIdentity(MNEMONIC);
});
// What the node answers to a simulation of a 190 000-gas tx (measured usage of open-window on diana).
const simulate = () =>
  vi.fn(
    async () => new Response(JSON.stringify({ gas_info: { gas_used: "190000" } }), { status: 200 }),
  ) as unknown as typeof fetch;
const state = (over: Partial<ChainState> = {}): ChainState => ({
  pqc: { registered: true, publicKey: id.pqc.publicKey },
  kem: { registered: false },
  account: { accountNumber: 7n, sequence: 3n },
  balanceUqor: 5_000_000n,
  ...over,
});

describe("close-window as a transaction step", () => {
  it("builds exactly one MsgCloseEVMWindow from the signing account, hybrid-signed, with a bounded gas", async () => {
    const plan = await buildPlan("close-window", id, NET, state(), simulate());
    const report = await dryRun(plan, id, NET);
    expect(report.broadcast).toBe(false);
    expect(report.messages).toHaveLength(1);
    expect(report.messages[0]?.typeUrl).toBe("/qorechain.pqc.v1.MsgCloseEVMWindow");
    expect(plan.signMode).toBe("hybrid");
    expect(plan.messages[0]?.value).toMatchObject({ sender: id.address });
    expect(BigInt(plan.fee.gas)).toBeLessThanOrEqual(300_000n);
  });

  it("needs the account's own ML-DSA key on chain, like open-window", () => {
    expect(() =>
      assertStepAllowed("close-window", state({ pqc: { registered: false } }), id),
    ).toThrow(/ML-DSA key/);
    expect(() => assertStepAllowed("close-window", state(), id)).not.toThrow();
  });

  it("a refused simulation is never broadcast, as for every step", async () => {
    const plan = await buildPlan("close-window", id, NET, state(), simulate());
    plan.simulation = { status: "refused", code: 2, message: "no window" } as never;
    await expect(broadcast(plan, id, NET)).rejects.toMatchObject({ code: "TX_WOULD_FAIL" });
  });
});

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const run = (argv: string[], env: Record<string, string> = {}) =>
  spawnSync(process.execPath, [CLI, ...argv], {
    env: {
      PATH: process.env.PATH ?? "",
      QORE_REST: "https://127.0.0.1:1",
      QORE_RPC: "https://127.0.0.1:1",
      ...env,
    },
    encoding: "utf8",
    timeout: 30_000,
  });

describe("close-window on the built CLI", () => {
  it("--help documents it and sends nothing (no key needed)", () => {
    const r = run(["close-window", "--help"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/close-window \[--broadcast\]/);
    expect(r.stdout).toMatch(/dry run prints/);
  });

  it("is a broadcasting command: the general help lists it among the flags that take --broadcast", () => {
    expect(run(["--help"]).stdout).toMatch(/Flags on .*close-window.*--broadcast/);
  });

  it("without a mnemonic it is a usage error (2) before any network call", () => {
    const r = run(["close-window"]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/QORE_MNEMONIC/);
  });

  it("an unknown flag is a usage error, and so is a positional", () => {
    expect(run(["close-window", "--now"], { QORE_MNEMONIC: MNEMONIC }).status).toBe(2);
    expect(run(["close-window", "extra"], { QORE_MNEMONIC: MNEMONIC }).status).toBe(2);
  });

  it("a dry run fails closed when the chain cannot be read, and --broadcast needs a persona (live-persona.test.ts)", () => {
    const r = run(["close-window"], { QORE_MNEMONIC: generateMnemonic(128) });
    expect(r.status).toBe(1);
    expect(r.stdout).not.toMatch(/txHash|"sender"/);
    const live = run(["close-window", "--broadcast"], { QORE_MNEMONIC: generateMnemonic(128) });
    expect(live.status).toBe(2);
    expect(live.stderr).toMatch(/NOT_A_PERSONA/);
  });
});
