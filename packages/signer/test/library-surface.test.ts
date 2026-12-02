import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// The library entry is what services (the gas sponsor, the indexer) import. It is key-free except for `unlockKey`.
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

describe("@liro/signer unlockKey", () => {
  it("is the only key-handling entry, and the other key sources stay out of the library", async () => {
    const lib = await import("../src/index.js");
    expect(typeof lib.unlockKey).toBe("function");
    for (const name of [
      "fdSource",
      "envSource",
      "keystoreSource",
      "ttyPassphrase",
      "handleFromData",
      "newKeystoreData",
      "loadIdentity",
      "keysInit",
      "keysRotateKem",
      "keysRotateMldsa",
    ]) {
      expect((lib as Record<string, unknown>)[name], name).toBeUndefined();
    }
  });

  it("opens an encrypted keystore with its passphrase and gives an opaque handle; a wrong passphrase is refused", async () => {
    const { mkdtempSync, rmSync, mkdirSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const { generateMnemonic } = await import("@qorechain/sdk");
    const { encryptKeystore } = await import("../src/keystore/crypto.js");
    const { encodeKeystoreData } = await import("../src/keystore/data.js");
    const { writeKeystoreFile } = await import("../src/keystore/file.js");
    const { newKeystoreData } = await import("../src/keystore/handle.js");
    const { unlockKey } = await import("../src/index.js");
    const dir = mkdtempSync(join(tmpdir(), "liro-unlock-"));
    try {
      mkdirSync(join(dir, "k"));
      const path = join(dir, "k", "keystore.json");
      const data = await newKeystoreData({
        mnemonic: generateMnemonic(256),
        network: "diana",
        sendNetworks: [],
      });
      const pass = "a long enough passphrase";
      writeKeystoreFile(
        path,
        encryptKeystore(encodeKeystoreData(data), pass, data.network, data.address, {
          kdf: { alg: "argon2id", m: 1024, t: 1, p: 1 },
          allowWeakKdf: true,
        }),
      );
      // the cheap test KDF is NOT accepted through the library: a service never opens a weakened keystore
      await expect(unlockKey({ path, passphrase: async () => pass })).rejects.toMatchObject({
        code: "KEYSTORE_WEAK_KDF",
      });
      const strong = join(dir, "k", "strong.json");
      writeKeystoreFile(
        strong,
        encryptKeystore(encodeKeystoreData(data), pass, data.network, data.address, {
          kdf: { alg: "argon2id", m: 65_536, t: 2, p: 1 },
        }),
      );
      await expect(
        unlockKey({ path: strong, passphrase: async () => "not the passphrase" }),
      ).rejects.toMatchObject({ code: "KEYSTORE_DECRYPT_FAILED" });
      const h = await unlockKey({ path: strong, passphrase: async () => pass });
      expect(h.kind).toBe("keystore");
      expect(h.address).toBe(data.address);
      expect(h.mldsaSign(new Uint8Array([1, 2, 3])).length).toBe(4627);
      h.lock();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
