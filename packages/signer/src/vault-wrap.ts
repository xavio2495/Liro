import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { kmac256 } from "@noble/hashes/sha3-addons.js";
import { mlkemDecapsulate, mlkemEncapsulate } from "@qorechain/qoreseal";
import { writer } from "./bridge/crypto.js";
import { SignerError } from "./config.js";

/**
 * Wrapping the decrypt-only seal seed for a vault (SPEC-VAULT §4, SPEC-KEYS §8). Layout of the wrapped value, in bytes:
 *   ct (1568, the ML-KEM-1024 encapsulation) || iv (12) || ciphertext (32) || tag (16)  = 1628
 * key = KMAC256(ss, Writer{ str("liro/vault/enrol/key/1"), bytes(ct) }, 256 bits, customisation "liro/vault/enrol/key/1")
 * AES-256-GCM, iv random, plaintext = the 32-byte seed, AAD = the length-framed `vaultAad` below. The vault decapsulates with
 * the enrolment key it re-derives, recomputes the AAD from what it knows (nonce, account, its own origin, its own public
 * key, the generation) and fails if ANY of them differs: a wrapped seed cannot be replayed to another vault, account or key.
 */
export const VAULT_LABEL = "liro/vault/enrol/1";
const KEY_LABEL = "liro/vault/enrol/key/1";
export const WRAPPED_SEED_BYTES = 1568 + 12 + 32 + 16;
const te = new TextEncoder();

export interface VaultBinding {
  nonce: Uint8Array;
  account: string;
  vaultOrigin: string;
  kemPublicKey: Uint8Array;
  /** the 32-byte id of the seal generation the seed belongs to */
  sealKeyHash: Uint8Array;
}

/** Writer{ str("liro/vault/enrol/1"), fixed(32) nonce, str(account), str(vaultOrigin), fixed(32) SHA-256(kemPublicKey), fixed(32) sealKeyHash } */
export function vaultAad(b: VaultBinding): Uint8Array {
  return writer()
    .str(VAULT_LABEL)
    .fixed(b.nonce, 32, "nonce")
    .str(b.account)
    .str(b.vaultOrigin)
    .fixed(
      new Uint8Array(createHash("sha256").update(b.kemPublicKey).digest()),
      32,
      "H(kemPublicKey)",
    )
    .fixed(b.sealKeyHash, 32, "sealKeyHash")
    .done();
}

const wrapKey = (ss: Uint8Array, ct: Uint8Array): Uint8Array =>
  kmac256(ss, writer().str(KEY_LABEL).bytes(ct).done(), {
    dkLen: 32,
    personalization: te.encode(KEY_LABEL),
  });

export function wrapSeedForVault(seed: Uint8Array, b: VaultBinding, iv?: Uint8Array): Uint8Array {
  if (seed.length !== 32) throw new SignerError("INVALID_ARGUMENT", "the seed is 32 bytes");
  if (b.kemPublicKey.length !== 1568)
    throw new SignerError("BAD_PARAMS", "kemPublicKey is 1568 bytes");
  const { cipherText: ct, sharedSecret: ss } = mlkemEncapsulate(b.kemPublicKey);
  const key = wrapKey(ss, ct);
  const nonce12 = iv ?? new Uint8Array(randomBytes(12));
  const c = createCipheriv("aes-256-gcm", key, nonce12);
  c.setAAD(vaultAad(b));
  const enc = Buffer.concat([c.update(seed), c.final()]);
  const out = new Uint8Array(Buffer.concat([ct, nonce12, enc, c.getAuthTag()]));
  key.fill(0);
  ss.fill(0);
  return out;
}

/** REFERENCE for the vault side (the page ports it): the seed, or a SignerError when anything it was bound to differs. */
export function unwrapSeedForVault(
  kemSecretKey: Uint8Array,
  wrapped: Uint8Array,
  b: VaultBinding,
): Uint8Array {
  if (wrapped.length !== WRAPPED_SEED_BYTES) {
    throw new SignerError("BAD_PARAMS", `a wrapped seed is ${WRAPPED_SEED_BYTES} bytes`);
  }
  const ct = wrapped.slice(0, 1568);
  const iv = wrapped.slice(1568, 1580);
  const enc = wrapped.slice(1580, 1612);
  const tag = wrapped.slice(1612);
  const ss = mlkemDecapsulate(kemSecretKey, ct);
  const key = wrapKey(ss, ct);
  try {
    const d = createDecipheriv("aes-256-gcm", key, iv);
    d.setAAD(vaultAad(b));
    d.setAuthTag(tag);
    return new Uint8Array(Buffer.concat([d.update(enc), d.final()]));
  } catch {
    throw new SignerError(
      "VAULT_UNWRAP_FAILED",
      "the wrapped seed is not for this vault, account, key or generation",
    );
  } finally {
    key.fill(0);
    ss.fill(0);
  }
}
