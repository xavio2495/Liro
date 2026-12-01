import { describe, expect, it } from "vitest";
import {
  normalizeTargets,
  parseArgs,
  parseWindow,
  positiveInt,
  positiveNumber,
} from "../src/args.js";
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

describe("window targets and scope", () => {
  const OK = "0x1111111111111111111111111111111111111111";
  const win = (...a: string[]) =>
    parseWindow(
      parseArgs(["--blocks", "10", "--max-txs", "2", "--max-value-uqor", "400000", ...a], {
        flags: ["--unscoped"],
        options: ["--blocks", "--max-txs", "--max-value-uqor", "--targets"],
      }),
    );

  it("requires exactly one of --targets or --unscoped", async () => {
    expect(await codeOf(() => win())).toBe("INVALID_ARGUMENT");
    expect(await codeOf(() => win("--unscoped", "--targets", OK))).toBe("INVALID_ARGUMENT");
    expect(win("--unscoped").allowedTargets).toEqual([]);
    expect(win("--targets", OK).allowedTargets).toEqual([OK]);
  });

  it("dedupes and lowercases targets, and rejects the zero address, junk and bad checksums", async () => {
    expect(normalizeTargets([OK, OK.toUpperCase().replace("0X", "0x")])).toEqual([OK]);
    const badSum = "0xFa1D3f564c77C04dE70fAA2CaD9040d93E539522".replace("Fa1D", "fA1D");
    const goodSum = "0xFa1D3f564c77C04dE70fAA2CaD9040d93E539522";
    expect(normalizeTargets([goodSum])).toEqual([goodSum.toLowerCase()]);
    for (const bad of [
      "0x0000000000000000000000000000000000000000",
      badSum,
      "0x123",
      "qor1xyz",
      "",
    ]) {
      expect(await codeOf(() => normalizeTargets([bad]))).toBe("INVALID_ARGUMENT");
    }
    const many = Array.from(
      { length: 17 },
      (_, i) => `0x${(i + 1).toString(16).padStart(40, "0")}`,
    );
    expect(await codeOf(() => normalizeTargets(many))).toBe("INVALID_ARGUMENT");
  });
});

describe("more guards", () => {
  it("caps the card max age at 365 days", async () => {
    const card = { issuedAt: "2026-12-01T12:00:00Z" };
    const now = new Date("2026-12-02T00:00:00Z");
    expect(await codeOf(() => assertCardFresh(card, { maxAgeMs: 366 * 86_400_000, now }))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(
      await codeOf(() => assertCardFresh(card, { maxAgeMs: 365 * 86_400_000, now })),
    ).toBeUndefined();
  });

  it("treats a non-string EVM chain id as NETWORK_REFUSED, not a TypeError", async () => {
    const net = {
      chainId: "qorechain-diana",
      rest: "https://r.test",
      rpc: "https://p.test",
      evmRpc: "https://e.test",
    };
    const ok = (b: unknown) => new Response(JSON.stringify(b), { status: 200 });
    for (const result of [undefined, null, 9800, { x: 1 }, ["0x2648"]]) {
      const f = async (url: string | URL | Request) => {
        const u = String(url);
        if (u.includes("node_info"))
          return ok({ default_node_info: { network: "qorechain-diana" } });
        if (u.startsWith("https://p.test"))
          return ok({ result: { node_info: { network: "qorechain-diana" } } });
        return ok({ result });
      };
      expect(await codeOf(() => assertDianaEndpoints(net, f as unknown as typeof fetch))).toBe(
        "NETWORK_REFUSED",
      );
    }
  });

  it("refuses a redirect instead of following it", async () => {
    const { safeFetch } = await import("../src/http.js");
    const orig = globalThis.fetch;
    let seen: RequestInit | undefined;
    globalThis.fetch = (async (_u: unknown, init?: RequestInit) => {
      seen = init;
      return new Response("{}");
    }) as typeof fetch;
    try {
      await safeFetch("https://x.test");
    } finally {
      globalThis.fetch = orig;
    }
    expect(seen?.redirect).toBe("error");
  });
});

describe("docId labels", () => {
  it("never accepts a label that could be read as a flag, and keeps accepting normal ones", async () => {
    const { parseDocId } = await import("../src/room.js");
    for (const bad of ["--broadcast", "-x", ".hidden", "UPPER", "a b", "", "x".repeat(65), "_a"]) {
      expect(await codeOf(() => parseDocId(bad))).toBe("INVALID_ARGUMENT");
    }
    for (const good of ["liro-first-doc", "take-1", "0a", "a.b_c-d", "x".repeat(64)]) {
      expect(parseDocId(good)).toHaveLength(32);
    }
  });
});
