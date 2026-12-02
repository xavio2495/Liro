import { SignerError } from "../config.js";
import { decryptWithKek, encryptWithKek, type KeystoreFile, kekOf } from "./crypto.js";
import {
  decodeKeystoreData,
  encodeKeystoreData,
  type KeystoreCounters,
  zeroiseKeystoreData,
} from "./data.js";
import { readKeystoreFile, writeKeystoreFile } from "./file.js";
import { handleFromData, type KeyHandle } from "./handle.js";

/**
 * An unlocked keystore for a long-running process (the bridge). It keeps the key handle AND the file's derived key (not
 * the passphrase), so it can record counters (device-list and card sequence numbers) as it signs: each bump re-reads the
 * file, changes the one counter, re-encrypts under a fresh nonce and writes atomically, wiping the plaintext at once, so no
 * second copy of the secrets lives in memory. A counter is saved BEFORE the signature that uses it is returned: a crash can
 * waste a number but never reuse one.
 */
export interface KeystoreSession {
  handle: KeyHandle;
  /** Current value of a counter, read from the file. */
  counter(name: keyof KeystoreCounters): Promise<number>;
  /** Raise a counter to `value` (strictly above the current one) and save it; returns `value`. */
  advanceCounter(name: keyof KeystoreCounters, value: number): Promise<number>;
  /** Atomically add one to a counter, save it, and return the new value (for numbers the signer itself chooses). */
  nextCounter(name: keyof KeystoreCounters): Promise<number>;
  isLocked(): boolean;
  /** Wipes the handle and the derived key. */
  lock(): void;
}

export async function openKeystoreSession(o: {
  path: string;
  passphrase: () => Promise<string>;
  allowWeakKdf?: boolean;
}): Promise<KeystoreSession> {
  const weak = o.allowWeakKdf ?? false;
  const file = readKeystoreFile(o.path, { allowWeakKdf: weak });
  const pass = await o.passphrase();
  const kek = kekOf(file, pass, { allowWeakKdf: weak });
  let locked = false;
  let chain: Promise<unknown> = Promise.resolve();

  const open = (f: KeystoreFile) => {
    const plain = decryptWithKek(f, kek);
    try {
      return decodeKeystoreData(plain);
    } finally {
      plain.fill(0);
    }
  };

  let handle: KeyHandle;
  try {
    const data = open(file);
    if (data.network !== file.network || data.address !== file.address) {
      zeroiseKeystoreData(data);
      throw new SignerError(
        "KEYSTORE_CORRUPT",
        "the keystore's header and content name different accounts",
      );
    }
    handle = await handleFromData(data, "keystore");
  } catch (err) {
    kek.fill(0);
    throw err;
  }

  const serial = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = chain.then(fn, fn);
    chain = next.catch(() => undefined);
    return next;
  };
  const guard = () => {
    if (locked) throw new SignerError("LOCKED", "the keystore is locked");
  };

  const bump = (name: keyof KeystoreCounters, pick: (current: number) => number): Promise<number> =>
    serial(async () => {
      guard();
      const f = readKeystoreFile(o.path, { allowWeakKdf: weak });
      const d = open(f);
      try {
        const value = pick(d.counters[name]);
        if (!Number.isSafeInteger(value) || value < 1) {
          throw new SignerError("INVALID_ARGUMENT", "a counter is a positive whole number");
        }
        if (value <= d.counters[name]) {
          throw new SignerError(
            "INVALID_ARGUMENT",
            `${name} must be above ${d.counters[name]}: a lower or equal number could bring an old signed object back`,
          );
        }
        d.counters[name] = value;
        const plain = encodeKeystoreData(d);
        try {
          const salt = Buffer.from(f.kdf.salt, "base64");
          const kdf = { alg: "argon2id" as const, m: f.kdf.m, t: f.kdf.t, p: f.kdf.p };
          const out = encryptWithKek(plain, kek, f.network, f.address, kdf, salt);
          writeKeystoreFile(o.path, out, { overwrite: true, viaBridge: true });
        } finally {
          plain.fill(0);
        }
        return value;
      } finally {
        zeroiseKeystoreData(d);
      }
    });

  return {
    handle,
    isLocked: () => locked,
    counter: (name) =>
      serial(async () => {
        guard();
        const d = open(readKeystoreFile(o.path, { allowWeakKdf: weak }));
        try {
          return d.counters[name];
        } finally {
          zeroiseKeystoreData(d);
        }
      }),
    advanceCounter: (name, value) => bump(name, () => value),
    nextCounter: (name) => bump(name, (current) => current + 1),
    lock: () => {
      if (locked) return;
      locked = true;
      kek.fill(0);
      handle.lock();
    },
  };
}
