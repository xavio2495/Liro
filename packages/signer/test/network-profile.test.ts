import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { generateMnemonic } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { assertSendAllowed, networkFromEnv, profileOrRefuse } from "../src/config.js";
import { exitCodeForError } from "../src/exit.js";
import { takeNetworkFlag } from "../src/main.js";

const code = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (e) {
    return (e as { code?: string }).code;
  }
  return undefined;
};

describe("networkFromEnv reads the profile (SIG-S-07)", () => {
  it("diana by default, with the profile's endpoints and ids", () => {
    const n = networkFromEnv({});
    expect(n).toMatchObject({
      chainId: "qorechain-diana",
      evmChainId: 9800,
      profile: "diana",
      rest: "https://api-testnet.qore.host",
      rpc: "https://rpc-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
    });
  });

  it("endpoint overrides win and lose their trailing slashes", () => {
    const n = networkFromEnv({
      QORE_REST: "https://r.example//",
      QORE_EVM_RPC: "https://e.example/",
    });
    expect(n.rest).toBe("https://r.example");
    expect(n.evmRpc).toBe("https://e.example");
  });

  it("a chain id of another network is refused", () => {
    expect(code(() => networkFromEnv({ QORE_CHAIN_ID: "qorechain-vladi" }))).toBe(
      "NETWORK_REFUSED",
    );
    expect(code(() => networkFromEnv({ QORE_CHAIN_ID: "other" }))).toBe("NETWORK_REFUSED");
  });

  it("an unknown network, or mainnet without the opt-in, is a usage error (exit 2)", () => {
    for (const env of [
      { LIRO_NETWORK: "mainnet" },
      { LIRO_NETWORK: "vladi" },
      { LIRO_NETWORK: "" },
    ]) {
      let err: unknown;
      try {
        networkFromEnv(env);
      } catch (e) {
        err = e;
      }
      expect((err as { code: string }).code, JSON.stringify(env)).toBe("INVALID_ARGUMENT");
      expect(exitCodeForError(err)).toBe(2);
    }
  });

  it("mainnet with the opt-in reads the documented public endpoints (to verify, never to send); the environment still overrides", () => {
    const base = { LIRO_NETWORK: "vladi", LIRO_I_UNDERSTAND_MAINNET: "1" };
    expect(networkFromEnv(base)).toMatchObject({
      chainId: "qorechain-vladi",
      evmChainId: 9801,
      profile: "vladi",
      rest: "https://api.qore.host",
      rpc: "https://rpc.qore.host",
      evmRpc: "https://evm.qore.host",
    });
    const n = networkFromEnv({
      ...base,
      QORE_REST: "https://r.example",
      QORE_RPC: "https://p.example",
      QORE_EVM_RPC: "https://e.example",
    });
    expect(n).toMatchObject({
      rest: "https://r.example",
      rpc: "https://p.example",
      evmRpc: "https://e.example",
    });
  });
});

describe("a network without a deployment never sends", () => {
  it("assertSendAllowed: diana yes; mainnet refused even with the opt-in", () => {
    expect(() => assertSendAllowed({})).not.toThrow();
    expect(
      code(() => assertSendAllowed({ LIRO_NETWORK: "vladi", LIRO_I_UNDERSTAND_MAINNET: "1" })),
    ).toBe("NETWORK_REFUSED");
    expect(code(() => profileOrRefuse({ LIRO_NETWORK: "vladi" }))).toBe("INVALID_ARGUMENT");
  });
});

describe("the global --network flag", () => {
  it("is removed from the arguments and sets LIRO_NETWORK", () => {
    const saved = process.env.LIRO_NETWORK;
    try {
      expect(takeNetworkFlag(["status", "--network", "diana", "--address", "x"])).toEqual([
        "status",
        "--address",
        "x",
      ]);
      expect(process.env.LIRO_NETWORK).toBe("diana");
      expect(takeNetworkFlag(["status"])).toEqual(["status"]);
    } finally {
      if (saved === undefined) delete process.env.LIRO_NETWORK;
      else process.env.LIRO_NETWORK = saved;
    }
  });

  it("without a value, with a flag as its value, or given twice: a usage error", () => {
    for (const argv of [
      ["status", "--network"],
      ["status", "--network", "--address"],
      ["--network", "a", "--network", "b"],
    ]) {
      expect(
        code(() => takeNetworkFlag(argv)),
        argv.join(" "),
      ).toBe("INVALID_ARGUMENT");
    }
  });
});

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
describe("on the built CLI", () => {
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

  it("--network mainnet / vladi without the opt-in: exit 2, before any network call", () => {
    for (const argv of [
      ["status", "--network", "mainnet"],
      ["status", "--network", "vladi"],
    ]) {
      const r = run(argv);
      expect(r.status, argv.join(" ")).toBe(2);
      expect(r.stderr).toMatch(/unknown network|mainnet profile/);
    }
  });

  it("mainnet with the opt-in and a fresh mnemonic still refuses --broadcast (exit 1, NETWORK_REFUSED), before any network call", () => {
    const r = run(["close-window", "--network", "vladi", "--broadcast"], {
      LIRO_I_UNDERSTAND_MAINNET: "1",
      QORE_EVM_RPC: "https://127.0.0.1:1",
      QORE_MNEMONIC: generateMnemonic(128),
    });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/NETWORK_REFUSED.*no pinned Liro deployment/);
  });

  it("--help documents the flag", () => {
    expect(run(["--help"]).stdout).toMatch(/--network diana\|vladi/);
  });
});
