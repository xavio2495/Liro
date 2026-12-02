import * as nodeCrypto from "node:crypto";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { SignerError } from "../config.js";

/**
 * The keystore's cryptography (SPEC-KEYS §2): the passphrase goes through Argon2id (RFC 9106) to a 256-bit key, which
 * encrypts the plaintext with AES-256-GCM. The associated data binds the file to its network, its account AND its
 * KDF parameters, so a file whose parameters were edited fails to decrypt instead of being "downgraded".
 *
 * Nothing here knows what the plaintext means; see data.ts for that.
 */

/** Argon2id cost parameters as stored in the file: memory in KiB, passes, lanes. */
export interface KdfParams {
  alg: "argon2id";
  m: number;
  t: number;
  p: number;
}

/** Production parameters: 256 MiB, 3 passes, 1 lane (RFC 9106 second recommended option, with more memory). */
export const KDF_DEFAULT: Readonly<KdfParams> = Object.freeze({
  alg: "argon2id",
  m: 262_144,
  t: 3,
  p: 1,
});

/**
 * What a keystore FILE may ask for. The file is untrusted input until it decrypts, and its parameters are read before
 * that: a huge `m` would make opening a hostile file exhaust memory. Floors stop a weakened file from being accepted
 * silently; ceilings stop a denial of service. Tests that need cheap parameters say so explicitly (`allowWeakKdf`).
 */
export const KDF_FLOOR = Object.freeze({ m: 65_536, t: 2, p: 1 });
export const KDF_CEILING = Object.freeze({ m: 1_048_576, t: 12, p: 8 });

export const SALT_LEN = 16;
export const NONCE_LEN = 12;
const TAG_LEN = 16;
const KEY_LEN = 32;

const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
const u64 = (n: number): Buffer => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};
const framed = (b: Uint8Array): Buffer => Buffer.concat([u32(b.length), b]);
const str = (s: string): Buffer => framed(Buffer.from(s, "utf8"));

/**
 * `H(domain, fields...)` exactly as the envelope defines it (SHAKE256 over `str(domain)` and the length-framed
 * fields, 32 bytes). Written here because the envelope does not export its `hash`; a test compares the two.
 */
export function H(domain: string, ...fields: Uint8Array[]): Uint8Array {
  return createHash("shake256", { outputLength: 32 })
    .update(Buffer.concat([str(domain), ...fields.map(framed)]))
    .digest();
}

export function keystoreAad(
  network: string,
  address: string,
  kdf: KdfParams,
  salt: Uint8Array,
): Uint8Array {
  return H(
    "liro/v2/keystore",
    Buffer.from("v1"),
    Buffer.from(network, "utf8"),
    Buffer.from(address, "utf8"),
    Buffer.from(kdf.alg, "utf8"),
    u64(kdf.m),
    u64(kdf.t),
    u64(kdf.p),
    salt,
  );
}

/** The passphrase as bytes: NFKC-normalised so the same typed phrase always gives the same key. Never empty. */
export function passphraseBytes(passphrase: string): Buffer {
  const normalised = passphrase.normalize("NFKC");
  if (normalised.length === 0) {
    throw new SignerError("INVALID_ARGUMENT", "the keystore passphrase must not be empty");
  }
  return Buffer.from(normalised, "utf8");
}

export function checkKdf(kdf: KdfParams, allowWeak = false): void {
  const ints = [kdf.m, kdf.t, kdf.p].every((n) => Number.isSafeInteger(n) && n > 0);
  if (kdf.alg !== "argon2id" || !ints) {
    throw new SignerError("KEYSTORE_CORRUPT", "the keystore asks for an unsupported KDF");
  }
  if (kdf.m > KDF_CEILING.m || kdf.t > KDF_CEILING.t || kdf.p > KDF_CEILING.p) {
    throw new SignerError(
      "KEYSTORE_CORRUPT",
      "the keystore's KDF parameters are above what this program accepts",
    );
  }
  if (!allowWeak && (kdf.m < KDF_FLOOR.m || kdf.t < KDF_FLOOR.t || kdf.p < KDF_FLOOR.p)) {
    throw new SignerError(
      "KEYSTORE_WEAK_KDF",
      "the keystore's KDF parameters are below the minimum: it was made weakly or tampered with",
    );
  }
  if (kdf.m < 8 * kdf.p) {
    throw new SignerError("KEYSTORE_CORRUPT", "the keystore's KDF parameters are inconsistent");
  }
}

/**
 * Node 24.7+ has `crypto.argon2Sync`; the `@types/node` this repo pins (22.x) does not declare it, so it is typed here.
 * The runtime check turns an older Node into a clear error instead of "argon2Sync is not a function".
 */
type Argon2Sync = (
  algorithm: "argon2id",
  params: {
    message: Uint8Array;
    nonce: Uint8Array;
    parallelism: number;
    tagLength: number;
    memory: number;
    passes: number;
  },
) => Buffer;
const argon2Sync = (nodeCrypto as unknown as { argon2Sync?: Argon2Sync }).argon2Sync;

export function deriveKek(passphrase: string, kdf: KdfParams, salt: Uint8Array): Buffer {
  if (!argon2Sync) {
    throw new SignerError(
      "UNSUPPORTED_NODE",
      "the keystore needs Node 24.7 or newer (crypto.argon2Sync)",
    );
  }
  return argon2Sync("argon2id", {
    message: passphraseBytes(passphrase),
    nonce: salt,
    parallelism: kdf.p,
    tagLength: KEY_LEN,
    memory: kdf.m,
    passes: kdf.t,
  });
}

export interface EncryptOptions {
  kdf?: KdfParams;
  /** Tests only: fixed salt and nonce for known-answer vectors. Never pass these in production code. */
  salt?: Uint8Array;
  nonce?: Uint8Array;
  allowWeakKdf?: boolean;
}

/** What goes to disk, with every binary field base64. */
export interface KeystoreFile {
  v: 1;
  network: string;
  address: string;
  kdf: KdfParams & { salt: string };
  cipher: { alg: "AES-256-GCM"; nonce: string };
  /** ciphertext followed by the 16-byte GCM tag, base64 */
  ct: string;
}

const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");

export function encryptKeystore(
  plaintext: Uint8Array,
  passphrase: string,
  network: string,
  address: string,
  opts: EncryptOptions = {},
): KeystoreFile {
  const kdf = opts.kdf ?? KDF_DEFAULT;
  checkKdf(kdf, opts.allowWeakKdf);
  const salt = opts.salt ?? randomBytes(SALT_LEN);
  if (salt.length !== SALT_LEN) {
    throw new SignerError("INVALID_ARGUMENT", "keystore salt or nonce has the wrong length");
  }
  const key = deriveKek(passphrase, kdf, salt);
  try {
    return encryptWithKek(plaintext, key, network, address, kdf, salt, opts.nonce);
  } finally {
    key.fill(0);
  }
}

/**
 * Encrypt under an ALREADY DERIVED key (the Argon2id output) with the file's own salt and a FRESH random nonce. A running
 * bridge keeps only this key, not the passphrase, to save counters: the key opens this one file and can be wiped.
 */
export function encryptWithKek(
  plaintext: Uint8Array,
  key: Uint8Array,
  network: string,
  address: string,
  kdf: KdfParams,
  salt: Uint8Array,
  fixedNonce?: Uint8Array,
): KeystoreFile {
  const nonce = fixedNonce ?? randomBytes(NONCE_LEN);
  if (salt.length !== SALT_LEN || nonce.length !== NONCE_LEN) {
    throw new SignerError("INVALID_ARGUMENT", "keystore salt or nonce has the wrong length");
  }
  const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
  cipher.setAAD(keystoreAad(network, address, kdf, salt));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return {
    v: 1,
    network,
    address,
    kdf: { alg: "argon2id", m: kdf.m, t: kdf.t, p: kdf.p, salt: b64(salt) },
    cipher: { alg: "AES-256-GCM", nonce: b64(nonce) },
    ct: b64(ct),
  };
}

function decodeB64(label: string, value: unknown, len?: number): Buffer {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
    throw new SignerError("KEYSTORE_CORRUPT", `the keystore field ${label} is not base64`);
  }
  const b = Buffer.from(value, "base64");
  if (len !== undefined && b.length !== len) {
    throw new SignerError("KEYSTORE_CORRUPT", `the keystore field ${label} has the wrong length`);
  }
  return b;
}

/** Validate the file's shape (untrusted) and return it typed. Does not decrypt. */
export function parseKeystoreFile(raw: unknown, allowWeakKdf = false): KeystoreFile {
  const o = raw as Partial<KeystoreFile> | null;
  if (!o || typeof o !== "object" || o.v !== 1) {
    throw new SignerError("KEYSTORE_CORRUPT", "this is not a version-1 Liro keystore");
  }
  if (typeof o.network !== "string" || typeof o.address !== "string") {
    throw new SignerError("KEYSTORE_CORRUPT", "the keystore does not name its network and account");
  }
  const kdf = o.kdf as (KdfParams & { salt: string }) | undefined;
  if (!kdf || typeof kdf !== "object") {
    throw new SignerError("KEYSTORE_CORRUPT", "the keystore has no KDF parameters");
  }
  checkKdf({ alg: kdf.alg, m: kdf.m, t: kdf.t, p: kdf.p }, allowWeakKdf);
  decodeB64("kdf.salt", kdf.salt, SALT_LEN);
  if (!o.cipher || o.cipher.alg !== "AES-256-GCM") {
    throw new SignerError("KEYSTORE_CORRUPT", "the keystore uses an unsupported cipher");
  }
  decodeB64("cipher.nonce", o.cipher.nonce, NONCE_LEN);
  const ct = decodeB64("ct", o.ct);
  if (ct.length < TAG_LEN) throw new SignerError("KEYSTORE_CORRUPT", "the keystore is truncated");
  return o as KeystoreFile;
}

/**
 * Decrypt. A wrong passphrase and a damaged or edited file are indistinguishable (GCM fails either way) and the error
 * says so: the keystore is never partially decrypted, and the message does not help an attacker tell them apart.
 */
export function decryptKeystore(
  file: KeystoreFile,
  passphrase: string,
  opts: { allowWeakKdf?: boolean } = {},
): Buffer {
  const f = parseKeystoreFile(file, opts.allowWeakKdf);
  const salt = decodeB64("kdf.salt", f.kdf.salt, SALT_LEN);
  const key = deriveKek(passphrase, f.kdf, salt);
  try {
    return decryptWithKek(f, key);
  } finally {
    key.fill(0);
  }
}

/** The key of a keystore file, derived once (Argon2id) so that a running bridge can reopen and save it without the passphrase. */
export function kekOf(
  file: KeystoreFile,
  passphrase: string,
  opts: { allowWeakKdf?: boolean } = {},
): Buffer {
  const f = parseKeystoreFile(file, opts.allowWeakKdf);
  return deriveKek(passphrase, f.kdf, decodeB64("kdf.salt", f.kdf.salt, SALT_LEN));
}

/** Decrypt with an already derived key. The same failure for a wrong key and a damaged file. */
export function decryptWithKek(f: KeystoreFile, key: Uint8Array): Buffer {
  const nonce = decodeB64("cipher.nonce", f.cipher.nonce, NONCE_LEN);
  const salt = decodeB64("kdf.salt", f.kdf.salt, SALT_LEN);
  const ct = decodeB64("ct", f.ct);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
    decipher.setAAD(keystoreAad(f.network, f.address, f.kdf, salt));
    decipher.setAuthTag(ct.subarray(ct.length - TAG_LEN));
    return Buffer.concat([decipher.update(ct.subarray(0, ct.length - TAG_LEN)), decipher.final()]);
  } catch {
    throw new SignerError(
      "KEYSTORE_DECRYPT_FAILED",
      "could not open the keystore: wrong passphrase, or the file is damaged or was changed",
    );
  }
}
