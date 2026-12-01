import { describe, expect, it } from "vitest";
import { parseArgs, positiveInt, positiveNumber } from "../src/args.js";
import { assertCardFresh } from "../src/card.js";
import { assertQorAddress } from "../src/chain.js";
import { SignerError } from "../src/config.js";
import { assertDianaEndpoints } from "../src/net.js";

const codeOf = async (fn: () => unknown): Promise<string | undefined> => {
  try {
    await fn();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("strict flag parsing", () => {
  const spec = { flags: ["--broadcast"], options: ["--blocks"] };
  it("accepts known flags and options", () => {
    const p = parseArgs(["--broadcast", "--blocks", "5"], spec);
    expect(p.flags.has("--broadcast")).toBe(true);
    expect(p.options.get("--blocks")).toBe("5");
  });
  for (const bad of [
    "--dryrun",
    "--dry",
    "--dry-run=true",
    "-n",
    "--broadcast=1",
    "--broadcastt",
  ]) {
    it(`rejects ${bad} instead of ignoring it`, async () => {
      expect(await codeOf(() => parseArgs([bad], spec))).toBe("INVALID_ARGUMENT");
    });
  }
  it("rejects a missing value, a repeated flag and stray arguments", async () => {
    expect(await codeOf(() => parseArgs(["--blocks"], spec))).toBe("INVALID_ARGUMENT");
    expect(await codeOf(() => parseArgs(["--blocks", "--broadcast"], spec))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(await codeOf(() => parseArgs(["--broadcast", "--broadcast"], spec))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(await codeOf(() => parseArgs(["extra"], spec))).toBe("INVALID_ARGUMENT");
  });
});

describe("numeric options", () => {
  it("accepts finite positive numbers only", async () => {
    expect(positiveNumber("x", "30")).toBe(30);
    for (const v of ["abc", "NaN", "Infinity", "-1", "0", "", "1e999", "0x10"]) {
      expect(await codeOf(() => positiveNumber("x", v))).toBe("INVALID_ARGUMENT");
    }
    expect(await codeOf(() => positiveInt("x", "17281", 17280))).toBe("INVALID_ARGUMENT");
    expect(await codeOf(() => positiveInt("x", "1.5", 17280))).toBe("INVALID_ARGUMENT");
  });

  it("assertCardFresh refuses a NaN, infinite or non-positive max age", async () => {
    const card = { issuedAt: "2026-12-01T12:00:00Z" };
    const now = new Date("2026-12-02T00:00:00Z");
    for (const maxAgeMs of [Number.NaN, Number.POSITIVE_INFINITY, 0, -5]) {
      expect(await codeOf(() => assertCardFresh(card, { maxAgeMs, now }))).toBe("INVALID_ARGUMENT");
    }
  });
});

describe("address validation", () => {
  it("accepts a real qor1 address and refuses anything else", async () => {
    const ok = "qor178nscfyp0cq2ac5x7un4u98xrj4ayp6pt0kw08";
    expect(assertQorAddress(ok)).toBe(ok);
    for (const bad of [
      "qor178nscfyp0cq2ac5x7un4u98xrj4ayp6pt0kw09", // bad checksum
      ok.toUpperCase(),
      "0xF1E70C24817E00aee286f7275e14e61cABD20741", // valid account, wrong form
      "../../etc/passwd",
      `${ok}/../x`,
      "",
    ]) {
      expect(await codeOf(() => assertQorAddress(bad))).toBe("INVALID_ARGUMENT");
    }
  });
});

describe("endpoint check", () => {
  const net = {
    chainId: "qorechain-diana",
    rest: "https://r.test",
    rpc: "https://p.test",
    evmRpc: "https://e.test",
  };
  const reply = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
  const fetchFor =
    (over: { rest?: string; rpc?: string; evm?: string } = {}) =>
    async (url: string | URL | Request) => {
      const u = String(url);
      if (u.includes("node_info") && u.startsWith("https://r.test")) {
        return reply({ default_node_info: { network: over.rest ?? "qorechain-diana" } });
      }
      if (u.startsWith("https://p.test"))
        return reply({ result: { node_info: { network: over.rpc ?? "qorechain-diana" } } });
      return reply({ result: over.evm ?? "0x2648" });
    };
  const run = (n: typeof net, f: ReturnType<typeof fetchFor>) =>
    assertDianaEndpoints(n, f as unknown as typeof fetch);

  it("passes when REST, RPC and EVM all say diana / 9800", async () => {
    await expect(run(net, fetchFor())).resolves.toBeUndefined();
  });
  it("refuses a REST, RPC or EVM that is another chain", async () => {
    expect(await codeOf(() => run(net, fetchFor({ rest: "qorechain-vladi" })))).toBe(
      "NETWORK_REFUSED",
    );
    expect(await codeOf(() => run(net, fetchFor({ rpc: "qorechain-vladi" })))).toBe(
      "NETWORK_REFUSED",
    );
    expect(await codeOf(() => run(net, fetchFor({ evm: "0x2649" })))).toBe("NETWORK_REFUSED");
  });
  it("refuses http endpoints before asking them anything", async () => {
    const f = fetchFor();
    expect(await codeOf(() => run({ ...net, rest: "http://r.test" }, f))).toBe("INSECURE_ENDPOINT");
    expect(await codeOf(() => run({ ...net, rpc: "http://p.test" }, f))).toBe("INSECURE_ENDPOINT");
    expect(await codeOf(() => run({ ...net, evmRpc: "http://e.test" }, f))).toBe(
      "INSECURE_ENDPOINT",
    );
  });
  it("fails closed when a node cannot be reached", async () => {
    const down = async () => {
      throw new Error("ECONNREFUSED");
    };
    expect(await codeOf(() => assertDianaEndpoints(net, down as unknown as typeof fetch))).toBe(
      "NETWORK_UNAVAILABLE",
    );
  });
});
