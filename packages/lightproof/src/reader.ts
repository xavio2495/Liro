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

  /**
   * Several storage words of one contract at one height. With a source that can batch, ONE request; every word is
   * still verified on its own against the app hash. Order of the result is the order of `slots`.
   */
  async storageWords(
    address: string,
    slots: readonly Uint8Array[],
    height: number,
  ): Promise<Verified<Uint8Array>[]> {
    if (slots.length === 0) return [];
    const header = await this.opts.headers.headerAt(height + 1);
    if (header.chainId !== this.opts.chainId) {
      throw new Error(`header is for chain ${header.chainId}, expected ${this.opts.chainId}`);
    }
    if (header.height !== height + 1) throw new Error("header is for another height");
    const batch = this.opts.proofs.evmStorageProofs;
    const proofs: StoreProof[] = batch
      ? await batch.call(this.opts.proofs, address, slots, height)
      : await Promise.all(
          slots.map((slot) =>
            this.opts.proofs.storeProof(EVM_STORE, evmStorageKey(address, slot), height),
          ),
        );
    if (proofs.length !== slots.length) throw new Error("a proof for every slot was expected");
    return proofs.map((fetched, i) => {
      // what is checked is what was asked for, never what the source says it answered
      const key = evmStorageKey(address, slots[i] as Uint8Array);
      verifyStoreProof(
        { store: EVM_STORE, key, value: fetched.value, proofs: fetched.proofs },
        header.appHash,
      );
      return {
        value: storedWord(fetched.value),
        warnings: header.warnings ?? [],
        ...(header.time ? { blockTime: header.time } : {}),
        stateHeight: height,
        appHash: header.appHash,
      };
    });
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

  /**
   * A verified slot reader for one contract at one height, with a cache. Reads asked for in the same tick (for example
   * by `Promise.all`) go out as one batched request when the proof source can batch.
   */
  slotReader(address: string, height: number): SlotReader {
    const cache = new Map<string, Promise<bigint>>();
    let queue: { slot: Uint8Array; resolve: (v: bigint) => void; reject: (e: unknown) => void }[] =
      [];
    const flush = (): void => {
      const batch = queue;
      queue = [];
      this.storageWords(
        address,
        batch.map((b) => b.slot),
        height,
      ).then(
        (words) =>
          batch.forEach((b, i) =>
            b.resolve(BigInt(`0x${bytesToHex((words[i] as Verified<Uint8Array>).value)}`)),
          ),
        (e) =>
          batch.forEach((b) => {
            cache.delete(bytesToHex(b.slot)); // a failed read is retried, not remembered
            b.reject(e);
          }),
      );
    };
    return (slot) => {
      const k = bytesToHex(slot);
      let hit = cache.get(k);
      if (!hit) {
        hit = new Promise<bigint>((resolve, reject) => {
          if (queue.length === 0) queueMicrotask(flush);
          queue.push({ slot, resolve, reject });
        });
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
