import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, describe, expect, it, vi } from "vitest";
import { SignerError } from "../src/config.js";
import { loadIdentity } from "../src/identity-source.js";
import { deriveIdentity } from "../src/keys.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import { encodeKeystoreData } from "../src/keystore/data.js";
import { writeKeystoreFile } from "../src/keystore/file.js";
import { newKeystoreData } from "../src/keystore/handle.js";
import { redact } from "../src/redact.js";

const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const MN24 = generateMnemonic(256);
const PASS = "correct horse battery staple";
const root = mkdtempSync(join(tmpdir(), "liro-idsrc-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const code = async (p: Promise<unknown>): Promise<string | undefined> => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};
async function keystoreAt(name: string, sendNetworks: string[]): Promise<string> {
  const dir = join(root, name);
  mkdirSync(dir);
  const data = await newKeystoreData({ mnemonic: MN24, network: "diana", sendNetworks });
  const path = join(dir, "keystore.json");
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  return path;
}

describe("the environment mnemonic (tests and the demo)", () => {
  it("is used when set, and gives the same identity as before", async () => {
    const id = await loadIdentity(false, { env: { QORE_MNEMONIC: MN24 } });
    expect(id.address).toBe((await deriveIdentity(MN24)).address);
  });
  it("a live send is refused for a published test mnemonic and for a non-persona", async () => {
    const abandon =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    expect(await code(loadIdentity(true, { env: { QORE_MNEMONIC: abandon } }))).toBe(
      "TEST_MNEMONIC",
    );
    expect(await code(loadIdentity(true, { env: { QORE_MNEMONIC: MN24 }, personaDir: root }))).toBe(
      "NOT_A_PERSONA",
    );
    expect(await code(loadIdentity(false, { env: { QORE_MNEMONIC: abandon } }))).toBeUndefined(); // dry runs are fine
  });
});

describe("the keystore (the default)", () => {
  it("unlocks with the passphrase and returns the account's identity, with a random seal key", async () => {
    const path = await keystoreAt("a", ["diana"]);
    const reader = vi.fn(async () => PASS);
    const id = await loadIdentity(false, {
      env: { LIRO_KEYSTORE: path },
      passphrase: reader,
      allowWeakKdf: true,
    });
    expect(id.address).toBe((await deriveIdentity(MN24)).address);
    expect(reader).toHaveBeenCalledTimes(1);
    const mnemonicDerived = (await deriveIdentity(MN24)).seal.mlkemPublicKey;
    expect(Buffer.from(id.seal.mlkemPublicKey).equals(Buffer.from(mnemonicDerived))).toBe(false);
  });

  it("the passphrase is registered with the redactor: it never appears in any later error text", async () => {
    const path = await keystoreAt("b", ["diana"]);
    await loadIdentity(false, {
      env: { LIRO_KEYSTORE: path },
      passphrase: async () => PASS,
      allowWeakKdf: true,
    });
    expect(redact(`failed with ${PASS} inside`, {})).not.toContain(PASS);
  });

  it("a live send needs the keystore to allow the network (keys allow-send), not a persona", async () => {
    const allowed = await keystoreAt("c", ["diana"]);
    const denied = await keystoreAt("d", []);
    const env = (p: string) => ({ LIRO_KEYSTORE: p });
    expect(
      await code(
        loadIdentity(true, { env: env(allowed), passphrase: async () => PASS, allowWeakKdf: true }),
      ),
    ).toBeUndefined();
    expect(
      await code(
        loadIdentity(true, { env: env(denied), passphrase: async () => PASS, allowWeakKdf: true }),
      ),
    ).toBe("SEND_NOT_ALLOWED");
  });

  it("mainnet never sends, even with the opt-in and an allowed keystore", async () => {
    const path = await keystoreAt("e", ["vladi", "diana"]);
    const env = { LIRO_KEYSTORE: path, LIRO_NETWORK: "vladi", LIRO_I_UNDERSTAND_MAINNET: "1" };
    expect(
      await code(loadIdentity(true, { env, passphrase: async () => PASS, allowWeakKdf: true })),
    ).toBe("NETWORK_REFUSED");
  });

  it("a wrong passphrase fails; a missing keystore says how to make one and never prompts", async () => {
    const path = await keystoreAt("f", ["diana"]);
    expect(
      await code(
        loadIdentity(false, {
          env: { LIRO_KEYSTORE: path },
          passphrase: async () => "wrong wrong wrong",
          allowWeakKdf: true,
        }),
      ),
    ).toBe("KEYSTORE_DECRYPT_FAILED");
    const reader = vi.fn(async () => PASS);
    let msg = "";
    try {
      await loadIdentity(false, {
        env: { LIRO_KEYSTORE: join(root, "none.json") },
        passphrase: reader,
      });
    } catch (e) {
      msg = (e as Error).message;
    }
    expect(msg).toMatch(/keys init/);
    expect(reader).not.toHaveBeenCalled();
  });
});
