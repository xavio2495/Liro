import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { deriveIdentity } from "../src/keys.js";
import {
  type KeysIO,
  keysAllowSend,
  keysBackup,
  keysImportEnv,
  keysInit,
  keysStatus,
} from "../src/keys-cmd.js";
import { keystoreSource } from "../src/keystore/sources.js";

const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const root = mkdtempSync(join(tmpdir(), "liro-keys-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const PASS = "a long enough passphrase";
const code = async (p: Promise<unknown>): Promise<string | undefined> => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

/** A scripted terminal: `said` records everything shown, answers come from the script. */
function io(
  passphrases: string[],
  words: () => string[] = () => [],
): KeysIO & { said: string[]; asked: string[] } {
  const said: string[] = [];
  const asked: string[] = [];
  const queue = [...passphrases];
  return {
    said,
    asked,
    passphrase: async () => {
      const next = queue.shift();
      if (next === undefined) throw new Error("unexpected extra passphrase prompt");
      return next;
    },
    ask: async (prompt) => {
      asked.push(prompt);
      const n = Number(prompt.match(/number (\d+)/)?.[1]);
      return words()[n - 1] ?? "";
    },
    say: (t) => said.push(t),
  };
}
const base = (dir: string) => ({ path: join(dir, "keystore.json"), kdf: WEAK, allowWeakKdf: true });
/** read the 24 words back out of what init showed */
const shownWords = (said: string[]): string[] =>
  [...said.join("\n").matchAll(/^\s+\d+\.\s+([a-z]+)$/gm)].map((m) => m[1] as string);

describe("keys init", () => {
  it("shows 24 words once, checks 3 of them, writes an encrypted keystore, and prints no secret in its result", async () => {
    const dir = join(root, "init");
    mkdirSync(dir);
    const t = io([PASS, PASS]);
    t.ask = async (prompt) =>
      shownWords(t.said)[Number(prompt.match(/number (\d+)/)?.[1]) - 1] ?? "";
    const r = await keysInit({ ...base(dir), io: t, pickPositions: () => [0, 11, 23] });
    expect(shownWords(t.said)).toHaveLength(24);
    expect(r.backupRequired).toBe(true);
    expect(JSON.stringify(r)).not.toContain(shownWords(t.said)[0] ?? "zzz-none");
    expect(statSync(join(dir, "keystore.json")).mode & 0o777).toBe(0o600);
    // the file does not contain the words in the clear
    const text = readFileSync(join(dir, "keystore.json"), "utf8");
    expect(text).not.toContain(shownWords(t.said)[3] ?? "zzz-none");
    // and it unlocks, with a RANDOM seal generation 1 (decision K-5)
    const h = await keystoreSource({ ...base(dir), passphrase: async () => PASS }).unlock();
    expect(h.address).toBe(r.address);
    expect(h.generations().seal).toEqual([
      expect.objectContaining({ n: 1, derivedFromMnemonic: false }),
    ]);
    expect(r.address).toBe((await deriveIdentity(shownWords(t.said).join(" "))).address);
    h.lock();
  });

  it("a wrong recovery word, mismatched passphrases or a short one write NOTHING", async () => {
    const dir = join(root, "init2");
    mkdirSync(dir);
    const wrong = io([PASS, PASS]);
    expect(await code(keysInit({ ...base(dir), io: wrong, pickPositions: () => [0, 1, 2] }))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(await code(keysInit({ ...base(dir), io: io([PASS, `${PASS}x`]) }))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(await code(keysInit({ ...base(dir), io: io(["short"]) }))).toBe("INVALID_ARGUMENT");
    expect(() => statSync(join(dir, "keystore.json"))).toThrow();
  });

  it("refuses to overwrite an existing keystore, before asking for anything", async () => {
    const dir = join(root, "init3");
    mkdirSync(dir);
    writeFileSync(join(dir, "keystore.json"), "x", { mode: 0o600 });
    const t = io([]);
    expect(await code(keysInit({ ...base(dir), io: t }))).toBe("EXISTS");
    expect(t.said).toEqual([]);
  });
});

describe("keys import-env", () => {
  const envFile = (dir: string, body: string) => {
    const f = join(dir, ".env.persona");
    writeFileSync(f, body, { mode: 0o600 });
    return f;
  };
  const MN12 =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  it("imports a persona file as a LEGACY account, warns about 12 words, and deletes nothing", async () => {
    const dir = join(root, "imp");
    mkdirSync(dir);
    const f = envFile(dir, `QORE_MNEMONIC="${MN12}"\n`);
    const r = await keysImportEnv({ ...base(dir), io: io([PASS, PASS]), file: f });
    expect(r.legacy).toBe(true);
    expect(r.warning).toMatch(/12-word/);
    expect(r.address).toBe((await deriveIdentity(MN12)).address);
    expect(readFileSync(f, "utf8")).toContain("QORE_MNEMONIC"); // the source file is untouched
    const h = await keystoreSource({ ...base(dir), passphrase: async () => PASS }).unlock();
    expect(h.generations().seal[0]?.derivedFromMnemonic).toBe(true);
    h.lock();
  });
  it("accepts export/single-quote/no-quote forms; refuses a file with no mnemonic line or an invalid one", async () => {
    const dir = join(root, "imp2");
    mkdirSync(dir);
    expect(
      (
        await keysImportEnv({
          ...base(dir),
          io: io([PASS, PASS]),
          file: envFile(dir, `export QORE_MNEMONIC='${MN12}'\n`),
        })
      ).address,
    ).toMatch(/^qor1/);
    const dir2 = join(root, "imp3");
    mkdirSync(dir2);
    expect(
      await code(
        keysImportEnv({ ...base(dir2), io: io([PASS, PASS]), file: envFile(dir2, "OTHER=1\n") }),
      ),
    ).toBe("NO_MNEMONIC");
    expect(
      await code(
        keysImportEnv({
          ...base(dir2),
          io: io([PASS, PASS]),
          file: envFile(dir2, 'QORE_MNEMONIC="not a mnemonic at all"\n'),
        }),
      ),
    ).toBe("BAD_MNEMONIC");
  });
});

describe("keys status, backup, allow-send", () => {
  const make = async (name: string) => {
    const dir = join(root, name);
    mkdirSync(dir);
    const t = io([PASS, PASS]);
    t.ask = async (prompt) =>
      shownWords(t.said)[Number(prompt.match(/number (\d+)/)?.[1]) - 1] ?? "";
    await keysInit({ ...base(dir), io: t, pickPositions: () => [0, 1, 2] });
    return dir;
  };

  it("status shows public facts only and needs the right passphrase", async () => {
    const dir = await make("st");
    const s = await keysStatus({ ...base(dir), io: io([PASS]) });
    expect(s.legacy).toBe(false);
    expect(s.sendNetworks).toEqual([]);
    // public metadata only: a field named mnemonic, seed or secret (derivedFromMnemonic is a boolean about origin) never appears
    expect(JSON.stringify(s)).not.toMatch(/"(mnemonic|seed|secret\w*|privateKey)"\s*:/i);
    expect(await code(keysStatus({ ...base(dir), io: io(["wrong passphrase!"]) }))).toBe(
      "KEYSTORE_DECRYPT_FAILED",
    );
  });

  it("backup writes a verified private copy, reports its sha256, and never overwrites", async () => {
    const dir = await make("bk");
    const out = join(dir, "backup.json");
    const r = await keysBackup({ ...base(dir), io: io([PASS]), out });
    expect(r.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(statSync(out).mode & 0o777).toBe(0o600);
    expect(await code(keysBackup({ ...base(dir), io: io([PASS]), out }))).toBe("EXISTS");
    expect(
      await code(
        keysBackup({ ...base(dir), io: io(["nope nope nope"]), out: join(dir, "b2.json") }),
      ),
    ).toBe("KEYSTORE_DECRYPT_FAILED");
    expect(() => statSync(join(dir, "b2.json"))).toThrow(); // no copy for a wrong passphrase
    expect(
      await code(
        keysBackup({ ...base(dir), io: io([PASS]), out: join(dir, "no", "such", "b.json") }),
      ),
    ).toBe("INVALID_ARGUMENT");
  });

  it("allow-send adds the network, re-encrypts with a fresh salt and nonce, and the old passphrase still works", async () => {
    const dir = await make("al");
    const before = JSON.parse(readFileSync(join(dir, "keystore.json"), "utf8"));
    const r = await keysAllowSend({ ...base(dir), io: io([PASS]), network: "diana" });
    expect(r.sendNetworks).toEqual(["diana"]);
    const after = JSON.parse(readFileSync(join(dir, "keystore.json"), "utf8"));
    expect(after.kdf.salt).not.toBe(before.kdf.salt);
    expect(after.cipher.nonce).not.toBe(before.cipher.nonce);
    expect(after.kdf.m).toBe(before.kdf.m);
    const h = await keystoreSource({ ...base(dir), passphrase: async () => PASS }).unlock();
    expect(h.canSendOn("diana")).toBe(true);
    expect(h.canSendOn("vladi")).toBe(false);
    h.lock();
    await keysAllowSend({ ...base(dir), io: io([PASS]), network: "diana" }); // idempotent
    expect(await code(keysAllowSend({ ...base(dir), io: io([PASS]), network: "Bad Net" }))).toBe(
      "INVALID_ARGUMENT",
    );
    chmodSync(join(dir, "keystore.json"), 0o644);
    expect(await code(keysStatus({ ...base(dir), io: io([PASS]) }))).toBe("KEYSTORE_PERMISSIONS");
  });
});

describe("keys import-env: send permission is opt-in", () => {
  it("an imported keystore may not send on any network unless asked", async () => {
    const { importSendNetworks } = await import("../src/keys-cmd.js");
    expect(importSendNetworks(undefined)).toEqual([]);
    expect(importSendNetworks("")).toEqual([]);
    expect(importSendNetworks("diana")).toEqual(["diana"]);
  });
});
