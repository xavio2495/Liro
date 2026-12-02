import { createHash, randomInt } from "node:crypto";
import { chmodSync, constants, copyFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { generateMnemonic } from "@qorechain/sdk";
import { SignerError } from "./config.js";
import { readBounded } from "./files.js";
import {
  decryptKeystore,
  type EncryptOptions,
  encryptKeystore,
  type KdfParams,
  type KeystoreFile,
  parseKeystoreFile,
} from "./keystore/crypto.js";
import { decodeKeystoreData, encodeKeystoreData, zeroiseKeystoreData } from "./keystore/data.js";
import { defaultKeystorePath, readKeystoreFile, writeKeystoreFile } from "./keystore/file.js";
import { handleFromData, legacyKeystoreData, newKeystoreData } from "./keystore/handle.js";
import type { PassphraseReader } from "./keystore/sources.js";

/**
 * `liro-signer keys ...` (SPEC-KEYS §2). All prompts go through `KeysIO`, so the commands are testable without a
 * terminal; the real one reads the passphrase with echo off and writes prompts to stderr (stdout stays JSON).
 */
export interface KeysIO {
  passphrase: PassphraseReader;
  /** a visible line (for the recovery words check) */
  ask: (prompt: string) => Promise<string>;
  /** text for the user, to stderr */
  say: (text: string) => void;
}

/**
 * The networks an IMPORTED keystore may send on: none unless asked (`--allow-send <network>` at import, or `keys
 * allow-send` later). Least privilege: an imported account can sign cards and anchors but cannot move funds by default.
 */
export function importSendNetworks(allow: string | undefined): string[] {
  return allow ? [allow] : [];
}

export interface KeysOptions {
  io: KeysIO;
  path?: string;
  network?: string;
  /** tests only */
  kdf?: KdfParams;
  allowWeakKdf?: boolean;
  /** tests only: which word positions to ask back */
  pickPositions?: () => number[];
}

export const MIN_PASSPHRASE_CHARS = 12;

const kdfOpts = (o: KeysOptions): Pick<EncryptOptions, "kdf" | "allowWeakKdf"> => ({
  ...(o.kdf ? { kdf: o.kdf } : {}),
  ...(o.allowWeakKdf ? { allowWeakKdf: true } : {}),
});

/** Ask for a NEW passphrase twice; it must match and be long enough. */
async function newPassphrase(io: KeysIO): Promise<string> {
  const a = await io.passphrase("New keystore passphrase: ");
  if (a.normalize("NFKC").length < MIN_PASSPHRASE_CHARS) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `the passphrase must be at least ${MIN_PASSPHRASE_CHARS} characters`,
    );
  }
  const b = await io.passphrase("Repeat it: ");
  if (a !== b)
    throw new SignerError("INVALID_ARGUMENT", "the two passphrases differ: nothing was written");
  return a;
}

function threePositions(): number[] {
  const out = new Set<number>();
  while (out.size < 3) out.add(randomInt(0, 24));
  return [...out].sort((x, y) => x - y);
}

export interface KeysSummary {
  address: string;
  evmAddress: string;
  keystore: string;
  network: string;
  sendNetworks: string[];
}

function summary(
  path: string,
  data: { address: string; network: string; sendNetworks: string[] },
  evm: string,
): KeysSummary {
  return {
    address: data.address,
    evmAddress: evm,
    keystore: path,
    network: data.network,
    sendNetworks: data.sendNetworks,
  };
}

/** Create a NEW identity: 24 words shown once and checked, a random seal key (K-5), an encrypted keystore. */
export async function keysInit(
  o: KeysOptions & { sendNetworks?: string[] },
): Promise<KeysSummary & { backupRequired: true }> {
  const path = o.path ?? defaultKeystorePath();
  try {
    statSync(path);
    throw new SignerError("EXISTS", `${path} already exists; refusing to overwrite a keystore`);
  } catch (err) {
    if (err instanceof SignerError) throw err;
  }
  const mnemonic = generateMnemonic(256);
  const words = mnemonic.split(" ");
  const pass = await newPassphrase(o.io);
  o.io.say(
    `\nYour 24 recovery words (write them down; they are shown ONCE):\n\n  ${words.map((w, i) => `${String(i + 1).padStart(2)}. ${w}`).join("\n  ")}\n\n` +
      "They restore your identity and your funds. They do NOT restore your document keys: that is the encrypted\nbackup file (keys backup).\n",
  );
  const positions = (o.pickPositions ?? threePositions)();
  for (const p of positions) {
    const typed = (await o.io.ask(`Type word number ${p + 1}: `)).trim().toLowerCase();
    if (typed !== words[p]) {
      throw new SignerError(
        "INVALID_ARGUMENT",
        "that word is not right: nothing was written. Run keys init again.",
      );
    }
  }
  const network = o.network ?? "diana";
  const data = await newKeystoreData({
    mnemonic,
    network,
    ...(o.sendNetworks ? { sendNetworks: o.sendNetworks } : {}),
  });
  const handle = await handleFromData(data, "keystore");
  const evm = handle.evmAddress;
  const file = encryptKeystore(
    encodeKeystoreData(data),
    pass,
    data.network,
    data.address,
    kdfOpts(o),
  );
  const result = summary(path, data, evm);
  handle.lock();
  writeKeystoreFile(path, file);
  return { ...result, backupRequired: true };
}

/** Parse `QORE_MNEMONIC="..."` out of a persona env file. Bounded; no other line is interpreted. */
function mnemonicFromEnvFile(file: string): string {
  const text = readBounded(file, 16 * 1024, "env file").toString("utf8");
  const m = text.match(
    /^\s*(?:export\s+)?QORE_MNEMONIC\s*=\s*(?:"([^"\n]+)"|'([^'\n]+)'|([^\s#]+(?: [^\s#]+)*))\s*$/m,
  );
  const phrase = m?.[1] ?? m?.[2] ?? m?.[3];
  if (!phrase) throw new SignerError("NO_MNEMONIC", `${file} has no QORE_MNEMONIC line`);
  return phrase.trim().replace(/\s+/g, " ");
}

/** One-time import of a persona env file into a keystore (a LEGACY account: 12 words allowed, warned). Deletes nothing. */
export async function keysImportEnv(
  o: KeysOptions & { file: string; sendNetworks?: string[] },
): Promise<KeysSummary & { legacy: true; warning?: string }> {
  const path = o.path ?? defaultKeystorePath();
  try {
    statSync(path);
    throw new SignerError("EXISTS", `${path} already exists; refusing to overwrite a keystore`);
  } catch (err) {
    if (err instanceof SignerError) throw err;
  }
  const mnemonic = mnemonicFromEnvFile(o.file);
  const pass = await newPassphrase(o.io);
  const data = await legacyKeystoreData({
    mnemonic,
    network: o.network ?? "diana",
    ...(o.sendNetworks ? { sendNetworks: o.sendNetworks } : {}),
  });
  const handle = await handleFromData(data, "keystore");
  const evm = handle.evmAddress;
  const file = encryptKeystore(
    encodeKeystoreData(data),
    pass,
    data.network,
    data.address,
    kdfOpts(o),
  );
  const result = summary(path, data, evm);
  const words = mnemonic.split(" ").length;
  handle.lock();
  writeKeystoreFile(path, file);
  return {
    ...result,
    legacy: true,
    ...(words < 24
      ? {
          warning: `this is a ${words}-word mnemonic: its ML-DSA key has only about ${(words * 11) / 2}-bit quantum security (SEC-12), and its seal keys derive from the mnemonic until you run keys rotate-kem --fresh`,
        }
      : {}),
  };
}

export interface KeysStatus extends KeysSummary {
  legacy: boolean;
  generations: ReturnType<Awaited<ReturnType<typeof handleFromData>>["generations"]>;
  counters: { deviceListSeq: number; rotationSeq: number; cardSeq: number };
}

/** Unlock and report PUBLIC facts only. */
export async function keysStatus(o: KeysOptions): Promise<KeysStatus> {
  const path = o.path ?? defaultKeystorePath();
  const file = readKeystoreFile(path, { allowWeakKdf: o.allowWeakKdf ?? false });
  const pass = await o.io.passphrase("Keystore passphrase: ");
  const plain = decryptKeystore(file, pass, { allowWeakKdf: o.allowWeakKdf ?? false });
  const data = decodeKeystoreData(plain);
  plain.fill(0);
  const handle = await handleFromData(data, "keystore");
  const out: KeysStatus = {
    address: data.address,
    evmAddress: handle.evmAddress,
    keystore: path,
    network: data.network,
    sendNetworks: [...data.sendNetworks],
    legacy: data.sealGenerations.some((g) => g.seed === null),
    generations: handle.generations(),
    counters: { ...data.counters },
  };
  handle.lock();
  return out;
}

/**
 * Export an encrypted copy. The keystore file IS already encrypted, so a backup is a verified copy: the signer copies it
 * to `out` (mode 0600, never over an existing file), re-opens the COPY with the passphrase to prove it works, and reports
 * its SHA-256 so the user can check it later.
 */
export async function keysBackup(
  o: KeysOptions & { out: string },
): Promise<{ out: string; sha256: string; address: string }> {
  const path = o.path ?? defaultKeystorePath();
  const file = readKeystoreFile(path, { allowWeakKdf: o.allowWeakKdf ?? false });
  const pass = await o.io.passphrase("Keystore passphrase: ");
  decryptKeystore(file, pass, { allowWeakKdf: o.allowWeakKdf ?? false }).fill(0);
  const sha256 = copyVerifiedBackup(path, o.out, pass, o.allowWeakKdf ?? false);
  return { out: o.out, sha256, address: file.address };
}

/**
 * Write an encrypted keystore that is only in MEMORY to `out` (mode 0600, never over an existing file) and prove the
 * file opens with the passphrase. A rotation uses it to put the backup holding the new key on disk BEFORE the keystore
 * itself changes, so a backup that cannot be written leaves the keystore exactly as it was.
 */
export function writeVerifiedBackup(
  file: KeystoreFile,
  out: string,
  pass: string,
  allowWeakKdf = false,
): string {
  try {
    statSync(dirname(out));
  } catch {
    throw new SignerError("INVALID_ARGUMENT", `the folder of ${out} does not exist`);
  }
  const bytes = Buffer.from(`${JSON.stringify(file, null, 2)}\n`, "utf8");
  try {
    writeFileSync(out, bytes, { flag: "wx", mode: 0o600 });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") {
      throw new SignerError("EXISTS", `${out} already exists; refusing to overwrite it`);
    }
    throw new SignerError(
      "INVALID_ARGUMENT",
      `the backup could not be written to ${out} (${(err as NodeJS.ErrnoException).code ?? "error"}): nothing was changed`,
    );
  }
  try {
    const copy = parseKeystoreFile(
      JSON.parse(readBounded(out, 16 * 1024 * 1024, "backup").toString("utf8")),
      allowWeakKdf,
    );
    decryptKeystore(copy, pass, { allowWeakKdf }).fill(0);
  } catch (err) {
    try {
      unlinkSync(out);
    } catch {
      // nothing to clean
    }
    throw err instanceof SignerError
      ? err
      : new SignerError("KEYSTORE_CORRUPT", "the backup copy could not be verified");
  }
  return createHash("sha256").update(bytes).digest("hex");
}

/** Copy the (already encrypted) keystore to `out`, mode 0600, never over an existing file, and prove the COPY opens. */
export function copyVerifiedBackup(
  path: string,
  out: string,
  pass: string,
  allowWeakKdf = false,
): string {
  try {
    statSync(dirname(out));
  } catch {
    throw new SignerError("INVALID_ARGUMENT", `the folder of ${out} does not exist`);
  }
  try {
    copyFileSync(path, out, constants.COPYFILE_EXCL);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") {
      throw new SignerError("EXISTS", `${out} already exists; refusing to overwrite it`);
    }
    throw err;
  }
  chmodSync(out, 0o600);
  try {
    const copy = parseKeystoreFile(
      JSON.parse(readBounded(out, 16 * 1024 * 1024, "backup").toString("utf8")),
      allowWeakKdf,
    );
    decryptKeystore(copy, pass, { allowWeakKdf }).fill(0);
  } catch (err) {
    try {
      unlinkSync(out);
    } catch {
      // nothing to clean
    }
    throw err instanceof SignerError
      ? err
      : new SignerError("KEYSTORE_CORRUPT", "the backup copy could not be verified");
  }
  return createHash("sha256")
    .update(readBounded(out, 16 * 1024 * 1024, "backup"))
    .digest("hex");
}

/** Allow live sends on a network (the keystore flag that replaces the interim persona list). Needs the passphrase. */
export async function keysAllowSend(o: KeysOptions & { network: string }): Promise<KeysSummary> {
  if (!/^[a-z][a-z0-9-]{1,31}$/.test(o.network)) {
    throw new SignerError("INVALID_ARGUMENT", "network: lowercase letters, digits, dashes");
  }
  const path = o.path ?? defaultKeystorePath();
  const file = readKeystoreFile(path, { allowWeakKdf: o.allowWeakKdf ?? false });
  const pass = await o.io.passphrase("Keystore passphrase: ");
  const plain = decryptKeystore(file, pass, { allowWeakKdf: o.allowWeakKdf ?? false });
  const data = decodeKeystoreData(plain);
  plain.fill(0);
  if (!data.sendNetworks.includes(o.network)) data.sendNetworks.push(o.network);
  const handle = await handleFromData(data, "keystore");
  const evm = handle.evmAddress;
  // re-encrypt with the file's own KDF parameters and a fresh salt and nonce
  const next = encryptKeystore(encodeKeystoreData(data), pass, file.network, file.address, {
    kdf: { alg: "argon2id", m: file.kdf.m, t: file.kdf.t, p: file.kdf.p },
    ...(o.allowWeakKdf ? { allowWeakKdf: true } : {}),
  });
  const result = summary(path, data, evm);
  handle.lock();
  zeroiseKeystoreData(data);
  writeKeystoreFile(path, next, { overwrite: true });
  return result;
}
