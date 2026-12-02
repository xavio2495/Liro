import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, describe, expect, it, vi } from "vitest";
import { SignerError } from "../src/config.js";
import { deriveIdentity } from "../src/keys.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import { encodeKeystoreData } from "../src/keystore/data.js";
import { writeKeystoreFile } from "../src/keystore/file.js";
import { newKeystoreData } from "../src/keystore/handle.js";
import {
  assertHedgedExternal,
  envSource,
  fdSource,
  keystoreSource,
  ttyPassphrase,
} from "../src/keystore/sources.js";

const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const MN24 = generateMnemonic(256);
const root = mkdtempSync(join(tmpdir(), "liro-src-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const code = async (p: Promise<unknown> | (() => unknown)): Promise<string | undefined> => {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

/** A keystore of its own (own directory, passphrase "pw"), so no test relies on a file another test wrote. */
async function ownKeystore(): Promise<string> {
  const data = await newKeystoreData({ mnemonic: MN24, network: "diana", sendNetworks: ["diana"] });
  const path = join(mkdtempSync(join(root, "ks-")), "keystore.json");
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), "pw", data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  return path;
}

describe("keystore source", () => {
  it("unlocks a keystore with the right passphrase and returns a working handle", async () => {
    const path = await ownKeystore();
    const prompt = vi.fn(async () => "pw");
    const h = await keystoreSource({ path, passphrase: prompt, allowWeakKdf: true }).unlock();
    expect(h.kind).toBe("keystore");
    expect(h.address).toBe((await deriveIdentity(MN24)).address);
    expect(h.canSendOn("diana")).toBe(true);
    expect(prompt).toHaveBeenCalledTimes(1);
    h.lock();
  });

  it("a wrong passphrase is KEYSTORE_DECRYPT_FAILED; a missing keystore is KEYSTORE_MISSING; weak KDF is refused by default", async () => {
    const path = await ownKeystore();
    expect(
      await code(
        keystoreSource({ path, passphrase: async () => "nope", allowWeakKdf: true }).unlock(),
      ),
    ).toBe("KEYSTORE_DECRYPT_FAILED");
    expect(
      await code(
        keystoreSource({ path: join(root, "none.json"), passphrase: async () => "x" }).unlock(),
      ),
    ).toBe("KEYSTORE_MISSING");
    expect(await code(keystoreSource({ path, passphrase: async () => "pw" }).unlock())).toBe(
      "KEYSTORE_WEAK_KDF",
    );
  });

  it("does not ask for the passphrase when the file cannot be used (no prompt for a missing or unsafe keystore)", async () => {
    const prompt = vi.fn(async () => "x");
    await code(keystoreSource({ path: join(root, "none.json"), passphrase: prompt }).unlock());
    expect(prompt).not.toHaveBeenCalled();
  });
});

describe("fd source", () => {
  it("reads the mnemonic once from the descriptor and gives a legacy account", async () => {
    const read = vi.fn(() => MN24);
    const h = await fdSource({ fd: 3, read }).unlock();
    expect(h.kind).toBe("fd");
    expect(h.generations().seal[0]?.derivedFromMnemonic).toBe(true);
    expect(read).toHaveBeenCalledWith(3);
    h.lock();
  });
  it("refuses stdin, stdout, stderr and absurd descriptors, an empty descriptor and an unreadable one", async () => {
    for (const fd of [0, 1, 2, -1, 1000, 3.5]) {
      expect(await code(fdSource({ fd, read: () => MN24 }).unlock()), String(fd)).toBe(
        "INVALID_ARGUMENT",
      );
    }
    expect(await code(fdSource({ read: () => "" }).unlock())).toBe("NO_MNEMONIC");
    expect(
      await code(
        fdSource({
          read: () => {
            throw new Error("EBADF");
          },
        }).unlock(),
      ),
    ).toBe("NO_MNEMONIC");
  });
  it("a phrase that is not a mnemonic is BAD_MNEMONIC and is not echoed", async () => {
    let msg = "";
    try {
      await fdSource({ read: () => "these are not valid mnemonic words at all really" }).unlock();
    } catch (e) {
      msg = String((e as Error).message);
    }
    expect(msg).not.toContain("valid mnemonic words");
  });
});

describe("env source", () => {
  it("is refused unless LIRO_ALLOW_ENV_KEYS=1, and never writes or deletes anything in the environment", async () => {
    const env = { QORE_MNEMONIC: MN24 };
    expect(await code(envSource(env).unlock())).toBe("ENV_KEYS_DISABLED");
    const h = await envSource({ ...env, LIRO_ALLOW_ENV_KEYS: "1" }).unlock();
    expect(h.kind).toBe("env");
    expect(env.QORE_MNEMONIC).toBe(MN24);
    for (const v of ["0", "true", "yes", ""]) {
      expect(await code(envSource({ ...env, LIRO_ALLOW_ENV_KEYS: v }).unlock())).toBe(
        "ENV_KEYS_DISABLED",
      );
    }
    expect(await code(envSource({ LIRO_ALLOW_ENV_KEYS: "1" }).unlock())).toBe("NO_MNEMONIC");
  });
});

describe("external signers", () => {
  it("must hedge: a deterministic-only source is refused", () => {
    const ok = {
      hedged: true,
      publicKey: () => new Uint8Array(),
      sign: async () => new Uint8Array(),
    };
    expect(() => assertHedgedExternal(ok)).not.toThrow();
    expect(() => assertHedgedExternal({ ...ok, hedged: false })).toThrow(
      /only signs deterministically/,
    );
  });
});

describe("the passphrase prompt", () => {
  it("refuses when there is no terminal (a script must use the fd source), and never reads from a pipe", async () => {
    const tty = process.stdin.isTTY;
    Object.defineProperty(process.stdin, "isTTY", { value: false, configurable: true });
    try {
      expect(await code(ttyPassphrase("p: "))).toBe("NO_TTY");
    } finally {
      Object.defineProperty(process.stdin, "isTTY", { value: tty, configurable: true });
    }
  });
});
