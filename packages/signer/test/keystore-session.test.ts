import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { decryptKeystore, encryptKeystore } from "../src/keystore/crypto.js";
import { decodeKeystoreData, encodeKeystoreData } from "../src/keystore/data.js";
import { readKeystoreFile, writeKeystoreFile } from "../src/keystore/file.js";
import { newKeystoreData } from "../src/keystore/handle.js";
import { acquireBridgeLock, assertNoBridge } from "../src/keystore/lock.js";
import { openKeystoreSession } from "../src/keystore/session.js";

const PASS = "a long enough passphrase";
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const root = mkdtempSync(join(tmpdir(), "liro-ksession-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const code = async (p: Promise<unknown> | (() => unknown)): Promise<string | undefined> => {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

async function fixture(name: string) {
  const dir = join(root, name);
  mkdirSync(dir);
  const path = join(dir, "keystore.json");
  const data = await newKeystoreData({
    mnemonic: generateMnemonic(256),
    network: "diana",
    sendNetworks: [],
  });
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  const open = () =>
    openKeystoreSession({ path, passphrase: async () => PASS, allowWeakKdf: true });
  const counters = () =>
    decodeKeystoreData(
      decryptKeystore(readKeystoreFile(path, { allowWeakKdf: true }), PASS, { allowWeakKdf: true }),
    ).counters;
  return { dir, path, open, counters, address: data.address };
}

describe("keystore session: counters saved without the passphrase", () => {
  it("a counter is saved to the file before it is used, and survives a restart", async () => {
    const f = await fixture("persist");
    const s = await f.open();
    expect(await s.advanceCounter("deviceListSeq", 5)).toBe(5);
    expect(f.counters().deviceListSeq).toBe(5);
    const fp = s.handle.mldsaFingerprint();
    s.lock();
    const again = await f.open();
    expect(await again.counter("deviceListSeq")).toBe(5);
    expect(again.handle.mldsaFingerprint()).toBe(fp); // the secrets were not damaged by the rewrite
    expect(await code(again.advanceCounter("deviceListSeq", 5))).toBe("INVALID_ARGUMENT");
    expect(await code(again.advanceCounter("deviceListSeq", 4))).toBe("INVALID_ARGUMENT");
    expect(await again.advanceCounter("deviceListSeq", 9)).toBe(9);
    again.lock();
  });

  it("each counter is its own; bad values are refused; the file stays private and keeps its salt but not its nonce", async () => {
    const f = await fixture("each");
    const before = readKeystoreFile(f.path, { allowWeakKdf: true });
    const s = await f.open();
    await s.advanceCounter("cardSeq", 3);
    expect(f.counters()).toMatchObject({ cardSeq: 3, deviceListSeq: 0, rotationSeq: 0 });
    for (const bad of [0, -1, 1.5, Number.NaN, 2 ** 53])
      expect(await code(s.advanceCounter("cardSeq", bad)), String(bad)).toBe("INVALID_ARGUMENT");
    const after = readKeystoreFile(f.path, { allowWeakKdf: true });
    expect(after.kdf.salt).toBe(before.kdf.salt);
    expect(after.cipher.nonce).not.toBe(before.cipher.nonce); // a fresh nonce for every save
    expect(statSync(f.path).mode & 0o077).toBe(0);
    s.lock();
  });

  it("concurrent bumps are applied one after another", async () => {
    const f = await fixture("serial");
    const s = await f.open();
    const results = await Promise.all([
      s.advanceCounter("cardSeq", 1),
      s.advanceCounter("cardSeq", 2),
      s.advanceCounter("cardSeq", 3),
    ]);
    expect(results).toEqual([1, 2, 3]);
    const racing = await Promise.allSettled([
      s.advanceCounter("deviceListSeq", 8),
      s.advanceCounter("deviceListSeq", 7),
    ]);
    expect(racing.map((r) => r.status)).toEqual(["fulfilled", "rejected"]); // the lower one lost, nothing went down
    expect(f.counters().deviceListSeq).toBe(8);
    s.lock();
  });

  it("after lock nothing can be read or saved, and a wrong passphrase opens nothing", async () => {
    const f = await fixture("locked");
    const s = await f.open();
    s.lock();
    expect(s.isLocked()).toBe(true);
    expect(await code(s.advanceCounter("cardSeq", 1))).toBe("LOCKED");
    expect(await code(s.counter("cardSeq"))).toBe("LOCKED");
    s.lock(); // twice is fine
    await expect(
      openKeystoreSession({ path: f.path, passphrase: async () => "nope", allowWeakKdf: true }),
    ).rejects.toMatchObject({ code: "KEYSTORE_DECRYPT_FAILED" });
    expect(f.counters().cardSeq).toBe(0);
  });
});

describe("the bridge lock: a CLI write cannot roll a counter back", () => {
  it("a second bridge refuses to start; the first releases and the lock is free again", () => {
    const path = join(root, "lock1.json");
    const release = acquireBridgeLock(path);
    expect(() => acquireBridgeLock(path)).toThrow(/already holds/);
    release();
    const again = acquireBridgeLock(path);
    again();
  });

  it("a stale lock (its process is gone) is replaced", () => {
    const path = join(root, "lock2.json");
    writeFileSync(`${path}.bridge`, "2147483646\n"); // not a live process
    expect(() => assertNoBridge(path)).not.toThrow();
    const release = acquireBridgeLock(path);
    release();
  });

  it("a CLI overwrite is refused while another live process holds the keystore, and the bridge's own save is not", async () => {
    const f = await fixture("cli");
    writeFileSync(`${f.path}.bridge`, `${process.ppid}\n`); // some other live process
    const file = readKeystoreFile(f.path, { allowWeakKdf: true });
    expect(await code(() => writeKeystoreFile(f.path, file, { overwrite: true }))).toBe(
      "KEYSTORE_IN_USE",
    );
    expect(
      await code(() => writeKeystoreFile(f.path, file, { overwrite: true, viaBridge: true })),
    ).toBeUndefined();
    rmSync(`${f.path}.bridge`);
    expect(await code(() => writeKeystoreFile(f.path, file, { overwrite: true }))).toBeUndefined();
  });
});
