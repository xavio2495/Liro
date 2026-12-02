/**
 * Keeping the newest verified header between visits. A returning client starts from the header it verified last time
 * instead of the pinned checkpoint, so it keeps moving forward on its own and the pin only matters for a first visit
 * or for a client that was away longer than the trusting period. A stored checkpoint is used only while it is younger
 * than the trusting period (an older one is as unusable as an old pin), never goes backwards past the pin, and is
 * ignored when it is for another chain or malformed. The store is the page's own storage: whoever can write it can
 * also change the page, so it adds no trust beyond what the page already has.
 */
import type { Checkpoint, TrustedHeaderChain } from "./chain.js";

export interface StoredCheckpoint {
  chainId: string;
  height: number;
  hash: string;
  /** block time of the header, ms since the epoch */
  timeMs: number;
}

export interface CheckpointStore {
  load(chainId: string): Promise<StoredCheckpoint | undefined>;
  save(c: StoredCheckpoint): Promise<void>;
}

export interface PinnedCheckpoint extends Checkpoint {
  /** block time of the pinned header, RFC 3339 */
  time: string;
}

const HEX64 = /^[0-9a-f]{64}$/;

function wellFormed(c: unknown): c is StoredCheckpoint {
  if (typeof c !== "object" || c === null) return false;
  const o = c as Record<string, unknown>;
  return (
    typeof o.chainId === "string" &&
    typeof o.hash === "string" &&
    HEX64.test(o.hash) &&
    typeof o.height === "number" &&
    Number.isSafeInteger(o.height) &&
    o.height > 0 &&
    typeof o.timeMs === "number" &&
    Number.isFinite(o.timeMs)
  );
}

/** The checkpoint to start from: the stored one when it is usable and ahead of the pin, else the pin. */
export function chooseCheckpoint(
  pinned: PinnedCheckpoint,
  stored: unknown,
  nowMs: number,
  trustingPeriodMs: number,
): { checkpoint: Checkpoint; from: "stored" | "pinned" } {
  const pin: Checkpoint = { chainId: pinned.chainId, height: pinned.height, hash: pinned.hash };
  if (
    wellFormed(stored) &&
    stored.chainId === pinned.chainId &&
    stored.height > pinned.height &&
    stored.timeMs <= nowMs + 60_000 &&
    nowMs < stored.timeMs + trustingPeriodMs
  ) {
    return {
      checkpoint: { chainId: stored.chainId, height: stored.height, hash: stored.hash },
      from: "stored",
    };
  }
  return { checkpoint: pin, from: "pinned" };
}

/** Save the chain's newest verified header if it is ahead of what the store holds. Returns whether it saved. */
export async function saveProgress(
  chain: TrustedHeaderChain,
  store: CheckpointStore,
): Promise<boolean> {
  const latest = chain.latestTrusted();
  if (!latest) return false;
  const have = await store.load(latest.chainId).catch(() => undefined);
  if (wellFormed(have) && have.height >= latest.height) return false;
  await store.save({
    chainId: latest.chainId,
    height: latest.height,
    hash: latest.hash,
    timeMs: latest.timeMs,
  });
  return true;
}

// ---------------------------------------------------------------- IndexedDB

interface IdbRequestLike<T> {
  result: T;
  error: unknown;
  onsuccess: (() => void) | null;
  onerror: (() => void) | null;
}
interface IdbStoreLike {
  get(key: string): IdbRequestLike<unknown>;
  put(value: unknown): IdbRequestLike<unknown>;
}
interface IdbDatabaseLike {
  transaction(
    name: string,
    mode: "readonly" | "readwrite",
  ): { objectStore(name: string): IdbStoreLike };
  createObjectStore?(name: string, options: { keyPath: string }): unknown;
  objectStoreNames?: { contains(name: string): boolean };
}
export interface IdbFactoryLike {
  open(
    name: string,
    version: number,
  ): IdbRequestLike<IdbDatabaseLike> & { onupgradeneeded: (() => void) | null };
}

const STORE = "checkpoints";

/** A CheckpointStore in IndexedDB, for the web app (works in a Worker too). `factory` is `indexedDB` unless overridden. */
export function indexedDbCheckpointStore(
  opts: { name?: string; factory?: IdbFactoryLike } = {},
): CheckpointStore {
  const name = opts.name ?? "liro-lightproof";
  const factory =
    opts.factory ?? (globalThis as unknown as { indexedDB: IdbFactoryLike }).indexedDB;
  if (!factory) throw new Error("no IndexedDB here");
  let opened: Promise<IdbDatabaseLike> | undefined;
  const open = (): Promise<IdbDatabaseLike> => {
    opened ??= new Promise((resolve, reject) => {
      const req = factory.open(name, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames?.contains(STORE))
          db.createObjectStore?.(STORE, { keyPath: "chainId" });
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    return opened;
  };
  const wait = <T>(req: IdbRequestLike<T>): Promise<T> =>
    new Promise((resolve, reject) => {
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  return {
    async load(chainId) {
      const db = await open();
      const got = await wait(db.transaction(STORE, "readonly").objectStore(STORE).get(chainId));
      return wellFormed(got) ? got : undefined;
    },
    async save(c) {
      const db = await open();
      await wait(db.transaction(STORE, "readwrite").objectStore(STORE).put(c));
    },
  };
}

/** A store in memory, for tests and for callers with nowhere to keep it. */
export function memoryCheckpointStore(): CheckpointStore {
  const m = new Map<string, StoredCheckpoint>();
  return {
    load: async (id) => m.get(id),
    save: async (c) => {
      m.set(c.chainId, c);
    },
  };
}
