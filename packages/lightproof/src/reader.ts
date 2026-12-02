import { bytesToHex, fromHex } from "./bytes.js";
import { type StoreProof, verifyStoreProof } from "./commitment.js";
import { EVM_STORE, evmCodeHashKey, evmStorageKey, storedWord } from "./evm.js";
import type { HeaderSource, HeaderWarning } from "./header.js";
import { PQC_STORE, type PqcEntry, parsePqcEntry, pqcAccountKey, pqcKemKey } from "./pqc.js";
import type { ProofSource } from "./source.js";

export interface LightReaderOptions {
  /** the chain id the headers must carry (from the network profile) */
  chainId: string;
  /** where verified headers come from (the header verifier plugs in here) */
  headers: HeaderSource;
  /** where proofs come from (untrusted) */
  proofs: ProofSource;
}

export interface Verified<T> {
  value: T;
  /** what the header verification noticed but passed (invalid signatures in a commit that still had a quorum) */
  warnings: readonly HeaderWarning[];
  /** the block time of the header the proof was checked against */
  blockTime?: string;
  /** the state height the proof is for (the app hash it was checked against is in the header of height + 1) */
  stateHeight: number;
  appHash: Uint8Array;
}

/** A reader of chain state in which every value was checked against an app hash from a verified header. */
export class LightReader {
  constructor(private readonly opts: LightReaderOptions) {}

  /** One store entry at a state height: its value, or null when the proof shows it absent. */
  async read(store: string, key: Uint8Array, height: number): Promise<Verified<Uint8Array | null>> {
    const header = await this.opts.headers.headerAt(height + 1);
    if (header.chainId !== this.opts.chainId) {
      throw new Error(`header is for chain ${header.chainId}, expected ${this.opts.chainId}`);
    }
    if (header.height !== height + 1) throw new Error("header is for another height");
    const fetched: StoreProof = await this.opts.proofs.storeProof(store, key, height);
    // what is checked is what was asked for, never what the source says it answered
    verifyStoreProof({ store, key, value: fetched.value, proofs: fetched.proofs }, header.appHash);
    return {
      value: fetched.value,
      warnings: header.warnings ?? [],
      ...(header.time ? { blockTime: header.time } : {}),
      stateHeight: height,
      appHash: header.appHash,
    };
  }

  /** The code hash of an account at a height, or null when it has none. */
  async codeHash(address: string, height: number): Promise<Verified<Uint8Array | null>> {
    return this.read(EVM_STORE, evmCodeHashKey(address), height);
  }

  /** One storage word of a contract (zero when the slot is proven empty). */
  async storageWord(
    address: string,
    slot: Uint8Array,
    height: number,
  ): Promise<Verified<Uint8Array>> {
    const r = await this.read(EVM_STORE, evmStorageKey(address, slot), height);
    return { ...r, value: storedWord(r.value) };
  }

  async pqcKem(address: string, height: number): Promise<Verified<PqcEntry | null>> {
    const r = await this.read(PQC_STORE, pqcKemKey(address), height);
    return { ...r, value: r.value ? parsePqcEntry(r.value) : null };
  }

  async pqcAccount(address: string, height: number): Promise<Verified<PqcEntry | null>> {
    const r = await this.read(PQC_STORE, pqcAccountKey(address), height);
    return { ...r, value: r.value ? parsePqcEntry(r.value) : null };
  }

  /** A verified slot reader for one contract at one height, with a cache, for the views in `layout`. */
  slotReader(address: string, height: number): SlotReader {
    const cache = new Map<string, Promise<bigint>>();
    return (slot) => {
      const k = bytesToHex(slot);
      let hit = cache.get(k);
      if (!hit) {
        hit = this.storageWord(address, slot, height).then((v) =>
          BigInt(`0x${bytesToHex(v.value)}`),
        );
        cache.set(k, hit);
      }
      return hit;
    };
  }
}

/** Reads one storage word by its slot. */
export type SlotReader = (slot: Uint8Array) => Promise<bigint>;

/** A slot reader over a plain table of slot values (hex), for tests and offline checks. Missing slots read as zero. */
export function tableSlotReader(table: Record<string, string>): SlotReader {
  const norm = new Map<string, bigint>();
  for (const [k, v] of Object.entries(table))
    norm.set(bytesToHex(fromHex(k)).padStart(64, "0"), BigInt(v));
  return async (slot) => norm.get(bytesToHex(slot)) ?? 0n;
}
