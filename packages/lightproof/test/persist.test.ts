import { describe, expect, it } from "vitest";
import {
  chooseCheckpoint,
  type IdbFactoryLike,
  indexedDbCheckpointStore,
  memoryCheckpointStore,
  type StoredCheckpoint,
  saveProgress,
  TrustedHeaderChain,
} from "../src/index.js";
import { CHAIN_ID, FakeChain, fakeVerifier, T0, vals } from "./fake-chain.js";

const DAY = 86_400_000;
const pin = {
  chainId: CHAIN_ID,
  height: 100,
  hash: "aa".repeat(32),
  time: new Date(T0 + 100_000).toISOString(),
};
const stored = (over: Partial<StoredCheckpoint> = {}): StoredCheckpoint => ({
  chainId: CHAIN_ID,
  height: 500,
  hash: "bb".repeat(32),
  timeMs: T0 + 500_000,
  ...over,
});
const now = T0 + 600_000;

describe("which checkpoint a returning client starts from", () => {
  it("uses the stored one when it is newer than the pin and inside the trusting period", () => {
    const c = chooseCheckpoint(pin, stored(), now, 14 * DAY);
    expect(c.from).toBe("stored");
    expect(c.checkpoint.height).toBe(500);
  });

  it("falls back to the pin for a stored header that is too old, from another chain, behind the pin, or malformed", () => {
    expect(chooseCheckpoint(pin, stored(), now + 15 * DAY, 14 * DAY).from).toBe("pinned");
    expect(chooseCheckpoint(pin, stored({ chainId: "other" }), now, 14 * DAY).from).toBe("pinned");
    expect(chooseCheckpoint(pin, stored({ height: 100 }), now, 14 * DAY).from).toBe("pinned");
    expect(chooseCheckpoint(pin, stored({ height: 50 }), now, 14 * DAY).from).toBe("pinned");
    expect(chooseCheckpoint(pin, stored({ hash: "xyz" }), now, 14 * DAY).from).toBe("pinned");
    expect(chooseCheckpoint(pin, stored({ timeMs: now + DAY }), now, 14 * DAY).from).toBe("pinned");
    expect(chooseCheckpoint(pin, { nonsense: true }, now, 14 * DAY).from).toBe("pinned");
    expect(chooseCheckpoint(pin, undefined, now, 14 * DAY).from).toBe("pinned");
  });
});

describe("saving progress", () => {
  it("keeps the newest verified header, only moves forward, and a returning chain carries on from it", async () => {
    const fake = new FakeChain({ setFor: () => vals(0, 10), from: 100, last: 400 });
    const mk = (height: number, hash: string) =>
      new TrustedHeaderChain({
        checkpoint: { chainId: CHAIN_ID, height, hash },
        verifier: fakeVerifier,
        source: fake.source(),
        now: () => T0 + 1_000_000,
      });
    const store = memoryCheckpointStore();
    const first = mk(100, fake.blockHashOf(100));
    expect(await saveProgress(first, store)).toBe(false); // nothing verified yet
    await first.headerAt(250);
    expect(await saveProgress(first, store)).toBe(true);
    expect((await store.load(CHAIN_ID))?.height).toBe(250);
    expect(await saveProgress(first, store)).toBe(false); // nothing newer
    await first.headerAt(300);
    expect(await saveProgress(first, store)).toBe(true);

    const kept = await store.load(CHAIN_ID);
    const pinned = {
      chainId: CHAIN_ID,
      height: 100,
      hash: fake.blockHashOf(100),
      time: new Date(T0 + 100_000).toISOString(),
    };
    const picked = chooseCheckpoint(pinned, kept, T0 + 1_000_000, 14 * DAY);
    expect(picked.from).toBe("stored");
    const second = mk(picked.checkpoint.height, picked.checkpoint.hash);
    expect((await second.headerAt(350)).height).toBe(350);
  });
});

/** the few parts of IndexedDB the adapter uses, behaving as the real one does (asynchronous callbacks) */
function fakeIdb(): IdbFactoryLike & { puts: number } {
  const rows = new Map<string, unknown>();
  const state = { puts: 0 };
  const later = (fn: () => void) => queueMicrotask(fn);
  const request = <T>(result: () => T) => {
    const r = {
      result: undefined as T,
      error: null as unknown,
      onsuccess: null as null | (() => void),
      onerror: null as null | (() => void),
    };
    later(() => {
      r.result = result();
      r.onsuccess?.();
    });
    return r;
  };
  const db = {
    objectStoreNames: { contains: () => false },
    createObjectStore: () => undefined,
    transaction: () => ({
      objectStore: () => ({
        get: (k: string) => request(() => rows.get(k)),
        put: (v: { chainId: string }) =>
          request(() => {
            state.puts++;
            rows.set(v.chainId, structuredClone(v));
            return v.chainId;
          }),
      }),
    }),
  };
  return Object.assign(
    {
      open() {
        const r = {
          result: db,
          error: null as unknown,
          onsuccess: null as null | (() => void),
          onerror: null as null | (() => void),
          onupgradeneeded: null as null | (() => void),
        };
        later(() => {
          r.onupgradeneeded?.();
          r.onsuccess?.();
        });
        return r;
      },
    },
    state,
  );
}

describe("the IndexedDB store", () => {
  it("saves and loads a checkpoint, and ignores a row that is not one", async () => {
    const idb = fakeIdb();
    const store = indexedDbCheckpointStore({ factory: idb });
    expect(await store.load(CHAIN_ID)).toBeUndefined();
    await store.save(stored());
    expect(await store.load(CHAIN_ID)).toEqual(stored());
    await store.save({ ...stored(), hash: "not hex" });
    expect(await store.load(CHAIN_ID)).toBeUndefined();
  });

  it("refuses to be built where there is no IndexedDB", () => {
    expect(() =>
      indexedDbCheckpointStore({ factory: undefined as unknown as IdbFactoryLike }),
    ).toThrow(/IndexedDB/);
  });
});
