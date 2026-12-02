import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// The library entry is what services (the gas sponsor, the indexer) import. It must stay key-free.
const root = (p: string) => fileURLToPath(new URL(`../${p}`, import.meta.url));

describe("@liro/signer library surface", () => {
  it("package.json exposes exactly the library entry (the CLI stays a bin)", () => {
    const pkg = JSON.parse(readFileSync(root("package.json"), "utf8"));
    expect(pkg.exports).toEqual({
      ".": { types: "./dist/index.d.ts", default: "./dist/index.js" },
    });
    expect(pkg.main).toBe("./dist/index.js");
    expect(pkg.bin["liro-signer"]).toBe("./dist/cli.js");
    expect(pkg.scripts.start).toBeUndefined();
  });

  it("exports the documented, key-free names", async () => {
    const lib = await import("../src/index.js");
    for (const name of [
      "quoteFees",
      "exactHybridGas",
      "COSMOS_GAS_PRICE",
      "feeUqor",
      "NETWORK_POLICY",
      "evmTransport",
      "safeFetch",
      "fetchJson",
      "redact",
      "redactShort",
      "escapeControl",
      "safeJson",
      "evmPublicClient",
      "readEvmWindow",
      "networkFromEnv",
      "assertSendAllowed",
      "assertNetworkEndpoints",
      "SignerError",
      "planNativeTx",
      "planEvmCall",
      "planWindowFor",
      "windowNeedsRotation",
      "broadcastWindow",
      "sendEvmCall",
      "broadcastNative",
      "readFeeAllowance",
      "assertAllowancePays",
    ]) {
      expect(typeof (lib as Record<string, unknown>)[name], name).not.toBe("undefined");
    }
  });

  it("exports nothing that takes or returns a mnemonic, a seed or a signing key", async () => {
    const names = Object.keys(await import("../src/index.js"));
    const forbidden =
      /[Mm]nemonic|[Ii]dentity|[Ss]eed|[Ss]ecret|[Pp]rivate|[Kk]eystore|[Pp]ersona|deriveI|^sign[A-Z]|[a-z]Sign[A-Z]/;
    expect(names.filter((n) => forbidden.test(n))).toEqual([]);
    // and the source of the entry never mentions the key modules
    const text = readFileSync(root("src/index.ts"), "utf8")
      .split("\n")
      .filter((l) => !l.trim().startsWith("//"))
      .join("\n");
    expect(text).not.toMatch(
      /keys\.js|personas\.js|readMnemonic|readSigningMnemonic|deriveIdentity/,
    );
  });

  it("importing the library does not touch the mnemonic or start the CLI", async () => {
    const before = process.env.QORE_MNEMONIC;
    process.env.QORE_MNEMONIC = "sentinel value that must stay";
    try {
      await import("../src/index.js");
      expect(process.env.QORE_MNEMONIC).toBe("sentinel value that must stay");
    } finally {
      if (before === undefined) delete process.env.QORE_MNEMONIC;
      else process.env.QORE_MNEMONIC = before;
    }
  });
});
