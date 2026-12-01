import { describe, expect, it } from "vitest";
import { parseArgs } from "../src/args.js";
import { SignerError } from "../src/config.js";
import { assertDianaEndpoints } from "../src/net.js";

// Reviewer-written probes for the live-tx gate: parser smuggling and endpoint-check edge cases.

const code = async (fn: () => unknown): Promise<string> => {
  try {
    await fn();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return "OK";
};

const spec = { flags: ["--broadcast"], options: ["--blocks", "--targets"] };

describe("parser: nothing sneaks a live broadcast, or hides one", () => {
  for (const args of [
    ["broadcast"], // bare word is a stray positional, not the flag
    ["--"],
    ["-"],
    ["--BROADCAST"],
    ["--broadcast", "--broadcast"],
    ["--broadcast=true"],
    ["--broadcast", "now"],
    [""],
    [" --broadcast"],
    ["--broadcast​"],
    ["—broadcast"], // em dash typo
  ]) {
    it(`rejects ${JSON.stringify(args)}`, async () => {
      expect(await code(() => parseArgs(args, spec))).toBe("INVALID_ARGUMENT");
    });
  }

  it("an option value cannot be another flag", async () => {
    expect(await code(() => parseArgs(["--blocks", "--broadcast"], spec))).toBe("INVALID_ARGUMENT");
    expect(await code(() => parseArgs(["--targets", "-1"], spec))).toBe("INVALID_ARGUMENT");
  });

  it("no flags means no broadcast", () => {
    expect(parseArgs([], spec).flags.has("--broadcast")).toBe(false);
  });
});

describe("assertDianaEndpoints edge cases", () => {
  const net = {
    chainId: "qorechain-diana",
    rest: "https://rest.example",
    rpc: "https://rpc.example",
    evmRpc: "https://evm.example",
  };
  const answer = (over: Partial<Record<"rest" | "rpc" | "evm", unknown>> = {}) =>
    (async (url: string | URL | Request) => {
      const u = String(url);
      const body = u.startsWith(net.rest)
        ? (over.rest ?? { default_node_info: { network: "qorechain-diana" } })
        : u.startsWith(net.rpc)
          ? (over.rpc ?? { result: { node_info: { network: "qorechain-diana" } } })
          : (over.evm ?? { jsonrpc: "2.0", id: 1, result: "0x2648" });
      return new Response(JSON.stringify(body), { status: 200 });
    }) as typeof fetch;

  it("baseline passes", async () => {
    expect(await code(() => assertDianaEndpoints(net, answer()))).toBe("OK");
  });

  it("mainnet EVM id 0x2649 (9801) is refused", async () => {
    expect(await code(() => assertDianaEndpoints(net, answer({ evm: { result: "0x2649" } })))).toBe(
      "NETWORK_REFUSED",
    );
  });

  for (const [name, over] of [
    ["REST body without the network field", { rest: {} }],
    ["RPC body without the network field", { rpc: {} }],
    ["EVM body without a result", { evm: { error: { code: -32601 } } }],
    ["REST network is mainnet", { rest: { default_node_info: { network: "qorechain-vladi" } } }],
    ["RPC network is mainnet", { rpc: { result: { node_info: { network: "qorechain-vladi" } } } }],
    ["EVM result is not a string", { evm: { result: 9800 } }],
  ] as const) {
    it(`refuses: ${name}`, async () => {
      expect(await code(() => assertDianaEndpoints(net, answer(over)))).toBe("NETWORK_REFUSED");
    });
  }

  it("a non-200 from any one of the three nodes fails closed", async () => {
    for (const bad of [net.rest, net.rpc, net.evmRpc]) {
      const f = (async (url: string | URL | Request) =>
        String(url).startsWith(bad)
          ? new Response("boom", { status: 503 })
          : (answer() as unknown as (u: string) => Promise<Response>)(String(url))) as typeof fetch;
      expect(await code(() => assertDianaEndpoints(net, f)), bad).toBe("NETWORK_UNAVAILABLE");
    }
  });

  it("a non-JSON 200 fails closed", async () => {
    const f = (async () => new Response("<html>", { status: 200 })) as typeof fetch;
    expect(await code(() => assertDianaEndpoints(net, f))).toBe("NETWORK_UNAVAILABLE");
  });

  it("each endpoint scheme is checked, including the EVM one, before any request", async () => {
    let calls = 0;
    const f = (async () => {
      calls++;
      return new Response("{}");
    }) as typeof fetch;
    for (const patch of [
      { rest: "http://rest.example" },
      { rpc: "ws://rpc.example" },
      { evmRpc: "http://evm.example" },
      { rest: "rest.example" },
      { rpc: "file:///etc/passwd" },
    ]) {
      expect(await code(() => assertDianaEndpoints({ ...net, ...patch }, f))).toBe(
        "INSECURE_ENDPOINT",
      );
    }
    expect(calls).toBe(0);
  });
});
