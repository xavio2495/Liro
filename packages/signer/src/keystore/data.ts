import { SignerError } from "../config.js";

/**
 * What is inside the encrypted keystore (SPEC-KEYS §2). It is only ever produced and read by this program, and only
 * after the AEAD has authenticated it, so it is JSON with base64 for bytes rather than a cross-implementation format.
 * It is still validated strictly: a keystore written by a newer or buggy version must fail loudly, not half-work.
 *
 * Deviation from the spec text, recorded: the secret root is the BIP-39 mnemonic as UTF-8 BYTES (zeroisable), not the
 * raw entropy, so no new dependency is needed to convert back; the string exists only inside the derivation call.
 */

export type GenerationStatus = "pending" | "active" | "retired";

/** A seal (ML-KEM-1024 + X25519) key generation. `seed === null` means "derived from the mnemonic" (legacy gen 0). */
export interface SealGeneration {
  n: number;
  seed: Uint8Array | null;
  /** H("liro/v2/kem-key-id", ek), hex: names the generation without exposing a key */
  kemKeyId: string;
  status: GenerationStatus;
  createdAt: number;
}

/** An account ML-DSA-87 generation. `seed === null` means the chain-canonical, mnemonic-derived key (gen 0). */
export interface MldsaGeneration {
  n: number;
  seed: Uint8Array | null;
  /** mldsaKeyFingerprint of its public key (the value the owner pin compares), 0x hex */
  keyFingerprint: string;
  status: GenerationStatus;
  /** height at which the chain registered this key, once known */
  registeredHeight?: number;
  createdAt: number;
}

export interface KeystoreCounters {
  /** last device-list `seq` signed: a lower one is refused (SPEC-KEYS §7) */
  deviceListSeq: number;
  /** last rotation-certificate `rotationSeq` */
  rotationSeq: number;
  /** last card `seq` */
  cardSeq: number;
}

export interface KeystoreData {
  v: 1;
  network: string;
  address: string;
  /** the mnemonic as UTF-8 bytes */
  mnemonic: Uint8Array;
  sealGenerations: SealGeneration[];
  mldsaGenerations: MldsaGeneration[];
  counters: KeystoreCounters;
  /** every rotation certificate this account issued, as base64 of the encoded certificate (SPEC-KEYS §5) */
  rotationCerts?: string[];
  /** networks on which this account may send live transactions (replaces the interim persona allow-list) */
  sendNetworks: string[];
  createdAt: number;
}

const HEX32 = /^[0-9a-f]{64}$/;
const FP = /^0x[0-9a-f]{64}$/;
const QOR = /^qor1[a-z0-9]{38}$/;
const NETWORK = /^[a-z][a-z0-9-]{1,31}$/;

const bad = (why: string): never => {
  throw new SignerError("KEYSTORE_CORRUPT", `the keystore content is not valid: ${why}`);
};
const isUint = (n: unknown): n is number =>
  typeof n === "number" && Number.isSafeInteger(n) && n >= 0;

const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");
function unb64(label: string, v: unknown, len?: number): Uint8Array {
  if (typeof v !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(v)) bad(`${label} is not base64`);
  const out = new Uint8Array(Buffer.from(v as string, "base64"));
  if (len !== undefined && out.length !== len) bad(`${label} has the wrong length`);
  return out;
}

export function encodeKeystoreData(d: KeystoreData): Uint8Array {
  validateKeystoreData(d);
  const json = {
    v: 1,
    network: d.network,
    address: d.address,
    mnemonic: b64(d.mnemonic),
    sealGenerations: d.sealGenerations.map((g) => ({ ...g, seed: g.seed ? b64(g.seed) : null })),
    mldsaGenerations: d.mldsaGenerations.map((g) => ({ ...g, seed: g.seed ? b64(g.seed) : null })),
    counters: d.counters,
    rotationCerts: d.rotationCerts ?? [],
    sendNetworks: d.sendNetworks,
    createdAt: d.createdAt,
  };
  return new TextEncoder().encode(JSON.stringify(json));
}

/** Throws KEYSTORE_CORRUPT unless every invariant of the structure holds. */
export function validateKeystoreData(d: KeystoreData): void {
  if (d.v !== 1) bad("unknown version");
  if (!NETWORK.test(d.network)) bad("network");
  if (!QOR.test(d.address)) bad("address");
  if (!(d.mnemonic instanceof Uint8Array) || d.mnemonic.length < 20 || d.mnemonic.length > 400) {
    bad("mnemonic");
  }
  if (!isUint(d.createdAt)) bad("createdAt");
  for (const k of ["deviceListSeq", "rotationSeq", "cardSeq"] as const) {
    if (!isUint(d.counters?.[k])) bad(`counters.${k}`);
  }
  if (d.rotationCerts !== undefined) {
    if (
      !Array.isArray(d.rotationCerts) ||
      d.rotationCerts.length > 64 ||
      d.rotationCerts.some(
        (c) => typeof c !== "string" || c.length > 40_000 || !/^[A-Za-z0-9+/]*={0,2}$/.test(c),
      )
    ) {
      bad("rotationCerts");
    }
  }
  if (!Array.isArray(d.sendNetworks) || d.sendNetworks.some((n) => !NETWORK.test(n))) {
    bad("sendNetworks");
  }
  if (new Set(d.sendNetworks).size !== d.sendNetworks.length) bad("sendNetworks has duplicates");

  const gens = (label: string, list: Array<SealGeneration | MldsaGeneration>) => {
    if (!Array.isArray(list) || list.length === 0 || list.length > 64) bad(`${label} count`);
    const ns = new Set<number>();
    let active = 0;
    let pending = 0;
    for (const g of list) {
      if (!isUint(g.n) || ns.has(g.n)) bad(`${label} numbering`);
      ns.add(g.n);
      if (!isUint(g.createdAt)) bad(`${label} createdAt`);
      if (g.seed !== null && !(g.seed instanceof Uint8Array && g.seed.length === 32)) {
        bad(`${label} seed`);
      }
      if (g.status === "active") active++;
      else if (g.status === "pending") pending++;
      else if (g.status !== "retired") bad(`${label} status`);
    }
    if (active !== 1) bad(`${label} must have exactly one active generation`);
    if (pending > 1) bad(`${label} has more than one pending generation`);
    // at most one generation may be mnemonic-derived (seed null): generation 0 of a legacy account
    if (list.filter((g) => g.seed === null).length > 1)
      bad(`${label} has two mnemonic-derived generations`);
  };
  gens("sealGenerations", d.sealGenerations);
  gens("mldsaGenerations", d.mldsaGenerations);
  for (const g of d.sealGenerations) if (!HEX32.test(g.kemKeyId)) bad("kemKeyId");
  for (const g of d.mldsaGenerations) {
    if (!FP.test(g.keyFingerprint)) bad("keyFingerprint");
    if (g.registeredHeight !== undefined && !isUint(g.registeredHeight)) bad("registeredHeight");
  }
}

export function decodeKeystoreData(bytes: Uint8Array): KeystoreData {
  let raw: Record<string, unknown>;
  try {
    raw = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as Record<
      string,
      unknown
    >;
  } catch {
    return bad("not JSON");
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) bad("not an object");
  const gen = (g: Record<string, unknown>) => ({
    ...g,
    seed: g.seed === null ? null : unb64("seed", g.seed, 32),
  });
  const list = (v: unknown): Array<Record<string, unknown>> =>
    Array.isArray(v) ? (v as Array<Record<string, unknown>>) : (bad("generation list") as never);
  const d = {
    v: raw.v,
    network: raw.network,
    address: raw.address,
    mnemonic: unb64("mnemonic", raw.mnemonic),
    sealGenerations: list(raw.sealGenerations).map(gen),
    mldsaGenerations: list(raw.mldsaGenerations).map(gen),
    counters: raw.counters,
    rotationCerts: raw.rotationCerts ?? [],
    sendNetworks: raw.sendNetworks,
    createdAt: raw.createdAt,
  } as unknown as KeystoreData;
  validateKeystoreData(d);
  return d;
}

/** Best-effort wipe of every secret byte in the structure (SEC-17). */
export function zeroiseKeystoreData(d: KeystoreData): void {
  d.mnemonic.fill(0);
  for (const g of d.sealGenerations) g.seed?.fill(0);
  for (const g of d.mldsaGenerations) g.seed?.fill(0);
}
