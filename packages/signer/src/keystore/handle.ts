import { randomBytes } from "node:crypto";
import { mldsaKeyFingerprint } from "@liro/envelope";
import { mldsa87 } from "@qorechain/pqc";
import { deriveSealKeys, type SealKeyPair, sealKeysFromSeed } from "@qorechain/qoreseal";
import { deriveUnifiedAccount, type PqcKeypair, validateMnemonic } from "@qorechain/sdk";
import { SignerError } from "../config.js";
import type { Identity } from "../keys.js";
import { H } from "./crypto.js";
import {
  type KeystoreData,
  type MldsaGeneration,
  type SealGeneration,
  zeroiseKeystoreData,
} from "./data.js";

/**
 * A generation-aware handle on an unlocked account (SPEC-KEYS §2.1). The point of the abstraction: the key that signs
 * is "the ACTIVE ML-DSA generation", never "whatever the mnemonic derives": after a chain-side `MsgRotatePQCKey` the
 * registered key is a random one, and a signer that re-derives from the mnemonic is rejected by the chain.
 *
 * Phase 1 bridge: `identity()` returns the same `Identity` the CLI already uses, built from the active generations, so
 * the existing commands work unchanged. Native signing will move behind this handle (the planner of piece 3).
 */
export interface KeyHandle {
  readonly kind: "keystore" | "fd" | "env";
  readonly address: string;
  readonly evmAddress: string;
  readonly network: string;
  /** public metadata only */
  generations(): {
    seal: Array<{ n: number; status: string; kemKeyId: string; derivedFromMnemonic: boolean }>;
    mldsa: Array<{
      n: number;
      status: string;
      keyFingerprint: string;
      derivedFromMnemonic: boolean;
    }>;
  };
  mldsaPublicKey(): Uint8Array;
  mldsaFingerprint(): string;
  /** hedged ML-DSA-87 signature (fresh randomness per call): the deterministic variant is never reachable from here */
  mldsaSign(message: Uint8Array): Uint8Array;
  /** seal keys to try when opening, active generation first (SPEC-KEYS §4) */
  sealKeysToTry(): SealKeyPair[];
  /**
   * A COPY of the ACTIVE seal generation's 32-byte seed, for `vault/enrol` and nothing else (SPEC-KEYS §8). A generation
   * derived from the recovery words (a legacy imported account) has no separable seed: it throws NO_SEPARABLE_SEED. The
   * caller wipes the copy.
   */
  exportSealSeedForVault(): { seed: Uint8Array; kemKeyId: string; n: number };
  /** the Identity the existing commands consume, from the ACTIVE generations */
  identity(): Identity;
  canSendOn(network: string): boolean;
  lock(): void;
  readonly locked: boolean;
}

/** A source of keys. `unlock` may prompt for a passphrase; the result never exposes the mnemonic or a seed. */
export interface KeySource {
  readonly kind: KeyHandle["kind"];
  unlock(): Promise<KeyHandle>;
}

const decode = (b: Uint8Array): string => new TextDecoder().decode(b);

export function kemKeyId(mlkemPublicKey: Uint8Array): string {
  return Buffer.from(H("liro/v2/kem-key-id", mlkemPublicKey)).toString("hex");
}

function sealKeysOf(g: SealGeneration, mnemonic: string): SealKeyPair {
  return g.seed ? sealKeysFromSeed(g.seed) : deriveSealKeys({ mnemonic });
}

/** The ML-DSA key of a generation. `canonical` is the chain-derived key from the mnemonic (generation 0). */
function mldsaKeysOf(g: MldsaGeneration, canonical: PqcKeypair): PqcKeypair {
  if (!g.seed) return canonical;
  const kp = mldsa87.keygen(g.seed);
  return { publicKey: kp.publicKey, secretKey: kp.secretKey };
}

/**
 * Build a handle from decrypted keystore data. Takes ownership of `data`: `lock()` WIPES it. A caller that still needs
 * the data afterwards (to save a changed keystore) must pass a COPY, or encode it first: a keystore saved after the handle
 * was locked would contain zeroed secrets (found by the rotate-kem test). Checks that every
 * generation's recorded fingerprint and key id match what its seed derives: a keystore that disagrees with itself is
 * refused, not used.
 */
export async function handleFromData(
  data: KeystoreData,
  kind: KeyHandle["kind"] = "keystore",
): Promise<KeyHandle> {
  let mnemonic: string | undefined = decode(data.mnemonic);
  if (!validateMnemonic(mnemonic)) {
    throw new SignerError(
      "KEYSTORE_CORRUPT",
      "the keystore's mnemonic is not a valid BIP-39 phrase",
    );
  }
  const account = await deriveUnifiedAccount(mnemonic);
  if (account.cosmos !== data.address) {
    throw new SignerError(
      "KEYSTORE_CORRUPT",
      "the keystore's mnemonic does not belong to its account",
    );
  }
  const sealByN = new Map<number, SealKeyPair>();
  for (const g of data.sealGenerations) {
    const keys = sealKeysOf(g, mnemonic);
    if (kemKeyId(keys.mlkemPublicKey) !== g.kemKeyId) {
      throw new SignerError(
        "KEYSTORE_CORRUPT",
        `seal generation ${g.n} does not match its recorded key id`,
      );
    }
    sealByN.set(g.n, keys);
  }
  const mldsaByN = new Map<number, PqcKeypair>();
  for (const g of data.mldsaGenerations) {
    const kp = mldsaKeysOf(g, account.pqc);
    if (mldsaKeyFingerprint(kp.publicKey).toLowerCase() !== g.keyFingerprint.toLowerCase()) {
      throw new SignerError(
        "KEYSTORE_CORRUPT",
        `ML-DSA generation ${g.n} does not match its recorded fingerprint`,
      );
    }
    mldsaByN.set(g.n, kp);
  }
  mnemonic = undefined; // the string is no longer needed; the bytes in `data` are wiped on lock

  const active = <T extends { status: string }>(list: T[]): T =>
    list.find((g) => g.status === "active") as T;
  let isLocked = false;
  const live = () => {
    if (isLocked) throw new SignerError("LOCKED", "the key handle is locked");
  };

  return {
    kind,
    address: data.address,
    evmAddress: account.evm,
    network: data.network,
    get locked() {
      return isLocked;
    },
    generations: () => ({
      seal: data.sealGenerations.map((g) => ({
        n: g.n,
        status: g.status,
        kemKeyId: g.kemKeyId,
        derivedFromMnemonic: g.seed === null,
      })),
      mldsa: data.mldsaGenerations.map((g) => ({
        n: g.n,
        status: g.status,
        keyFingerprint: g.keyFingerprint,
        derivedFromMnemonic: g.seed === null,
      })),
    }),
    mldsaPublicKey() {
      live();
      return (mldsaByN.get(active(data.mldsaGenerations).n) as PqcKeypair).publicKey;
    },
    mldsaFingerprint() {
      live();
      return active(data.mldsaGenerations).keyFingerprint;
    },
    mldsaSign(message) {
      live();
      const kp = mldsaByN.get(active(data.mldsaGenerations).n) as PqcKeypair;
      return mldsa87.sign(kp.secretKey, message, { hedged: true });
    },
    exportSealSeedForVault() {
      live();
      const g = active(data.sealGenerations);
      if (!g.seed) {
        throw new SignerError(
          "NO_SEPARABLE_SEED",
          "this account's seal key comes from its recovery words and has no seed of its own: run keys rotate-kem --fresh first",
        );
      }
      return { seed: new Uint8Array(g.seed), kemKeyId: g.kemKeyId, n: g.n };
    },
    sealKeysToTry() {
      live();
      const order = [...data.sealGenerations].sort(
        (a, b) => Number(b.status === "active") - Number(a.status === "active") || b.n - a.n,
      );
      return order
        .filter((g) => g.status !== "pending")
        .map((g) => sealByN.get(g.n) as SealKeyPair);
    },
    identity() {
      live();
      return {
        account,
        address: account.cosmos,
        evmAddress: account.evm,
        pqc: mldsaByN.get(active(data.mldsaGenerations).n) as PqcKeypair,
        seal: sealByN.get(active(data.sealGenerations).n) as SealKeyPair,
        classicalKey: {
          type: "eth_secp256k1" as const,
          privateKey: Uint8Array.from(Buffer.from(account.privateKey.replace(/^0x/, ""), "hex")),
          publicKey: Uint8Array.from(Buffer.from(account.publicKey.replace(/^0x/, ""), "hex")),
        },
      };
    },
    canSendOn: (network) => data.sendNetworks.includes(network),
    lock() {
      if (isLocked) return;
      isLocked = true;
      zeroiseKeystoreData(data);
      for (const k of sealByN.values()) {
        k.mlkemSecretKey.fill(0);
        k.x25519SecretKey.fill(0);
        k.seed.fill(0);
      }
      for (const k of mldsaByN.values()) if (k !== account.pqc) k.secretKey.fill(0);
      sealByN.clear();
      mldsaByN.clear();
    },
  };
}

/**
 * The content of a NEW keystore (decision K-5): the mnemonic, a RANDOM seal generation 1 (so no document of a new
 * account is ever sealed to a mnemonic-derived key), and the chain-canonical ML-DSA generation 0. Not written anywhere:
 * the caller encrypts and stores it.
 */
export async function newKeystoreData(args: {
  mnemonic: string;
  network: string;
  sendNetworks?: string[];
  now?: number;
}): Promise<KeystoreData> {
  if (!validateMnemonic(args.mnemonic)) {
    throw new SignerError("BAD_MNEMONIC", "the mnemonic is not a valid BIP-39 English phrase");
  }
  if (args.mnemonic.trim().split(/\s+/).length < 24) {
    // SEC-12: new identities need 24 words (256 bits): the ML-DSA derivation has no key stretching
    throw new SignerError("INVALID_ARGUMENT", "new identities need a 24-word mnemonic");
  }
  const account = await deriveUnifiedAccount(args.mnemonic);
  const seed = new Uint8Array(randomBytes(32));
  const seal = sealKeysFromSeed(seed);
  const createdAt = args.now ?? Math.floor(Date.now() / 1000);
  return {
    v: 1,
    network: args.network,
    address: account.cosmos,
    mnemonic: new TextEncoder().encode(args.mnemonic.trim().replace(/\s+/g, " ")),
    sealGenerations: [
      { n: 1, seed, kemKeyId: kemKeyId(seal.mlkemPublicKey), status: "active", createdAt },
    ],
    mldsaGenerations: [
      {
        n: 0,
        seed: null,
        keyFingerprint: mldsaKeyFingerprint(account.pqc.publicKey),
        status: "active",
        createdAt,
      },
    ],
    counters: { deviceListSeq: 0, rotationSeq: 0, cardSeq: 0 },
    sendNetworks: args.sendNetworks ?? [],
    createdAt,
  };
}

/**
 * A LEGACY account imported from a mnemonic: seal generation 0 and ML-DSA generation 0 are both mnemonic-derived.
 * 12-word phrases are accepted here (and warned about by the caller), never for new identities.
 */
export async function legacyKeystoreData(args: {
  mnemonic: string;
  network: string;
  sendNetworks?: string[];
  now?: number;
}): Promise<KeystoreData> {
  if (!validateMnemonic(args.mnemonic)) {
    throw new SignerError("BAD_MNEMONIC", "the mnemonic is not a valid BIP-39 English phrase");
  }
  const account = await deriveUnifiedAccount(args.mnemonic);
  const seal = deriveSealKeys({ mnemonic: args.mnemonic });
  const createdAt = args.now ?? Math.floor(Date.now() / 1000);
  return {
    v: 1,
    network: args.network,
    address: account.cosmos,
    mnemonic: new TextEncoder().encode(args.mnemonic.trim().replace(/\s+/g, " ")),
    sealGenerations: [
      { n: 0, seed: null, kemKeyId: kemKeyId(seal.mlkemPublicKey), status: "active", createdAt },
    ],
    mldsaGenerations: [
      {
        n: 0,
        seed: null,
        keyFingerprint: mldsaKeyFingerprint(account.pqc.publicKey),
        status: "active",
        createdAt,
      },
    ],
    counters: { deviceListSeq: 0, rotationSeq: 0, cardSeq: 0 },
    sendNetworks: args.sendNetworks ?? [],
    createdAt,
  };
}
