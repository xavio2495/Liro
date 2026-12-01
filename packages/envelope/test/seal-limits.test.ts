import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it, vi } from "vitest";
import { FILE_LIMITS } from "../src/config.js";
import { openDocument, sealDocument } from "../src/document.js";
import { type KeyResolver, LiroError } from "../src/index.js";
import { mapLimit } from "../src/pool.js";
import { baseParams, openArgs, type Persona, persona, registry, sealTo } from "./fixtures.js";

const owner = persona("owner", 0);
const alice = persona("alice", 1);
const all = [owner, alice];

const code = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e instanceof LiroError ? e : `other:${String(e)}`;
  }
  return undefined;
};

describe("one signature per seal", () => {
  it("signs the manifest once (no separate key probe) and still refuses a key that is not the registered one", async () => {
    const sign = vi.spyOn(mldsa87, "sign");
    try {
      await sealTo(owner, all);
      expect(sign).toHaveBeenCalledTimes(1);
    } finally {
      sign.mockRestore();
    }
  });

  it("a secret key that is not the registered key is refused before any recipient is looked up", async () => {
    const asked: string[] = [];
    const inner = registry(owner, alice);
    const resolver: KeyResolver = {
      resolve: async (a) => {
        asked.push(a);
        return inner.resolve(a);
      },
    };
    const wrong = persona("imposter", 9);
    const e = await code(
      sealDocument({
        ...baseParams(owner, all, { resolver }),
        uploader: { address: owner.address, secretKey: wrong.pq.secretKey },
      }),
    );
    expect(e).toBeInstanceOf(LiroError);
    expect((e as LiroError).code).toBe("UPLOADER_KEY_MISMATCH");
    expect(asked).toEqual([owner.address]); // only the uploader was asked
  });
});

describe("recipient resolution", () => {
  it("looks each address up once (the uploader is also a recipient) and never more than `concurrency` at a time", async () => {
    const people: Persona[] = [
      owner,
      ...Array.from({ length: 12 }, (_, i) => persona(`m${i}`, 10 + i)),
    ];
    const inner = registry(...people);
    let inFlight = 0;
    let peak = 0;
    const calls = new Map<string, number>();
    const resolver: KeyResolver = {
      resolve: async (a) => {
        calls.set(a, (calls.get(a) ?? 0) + 1);
        inFlight++;
        peak = Math.max(peak, inFlight);
        await new Promise((r) => setTimeout(r, 5));
        inFlight--;
        return inner.resolve(a);
      },
    };
    const { testEntropy: _t, ...params } = baseParams(owner, people);
    const s = await sealDocument({ ...params, resolver, concurrency: 4 });
    expect(s.envelope.manifest.members).toHaveLength(13);
    expect(peak).toBeGreaterThan(1);
    expect(peak).toBeLessThanOrEqual(4);
    expect([...calls.values()].every((n) => n === 1)).toBe(true);
    expect(calls.size).toBe(13);
  }, 60_000);

  it("the first problem reported does not depend on which lookup finishes first", async () => {
    const carol = persona("carol", 2);
    const bob = persona("bob", 3);
    const inner = registry(owner, alice); // carol and bob are unregistered
    for (const delays of [
      [1, 20],
      [20, 1],
    ]) {
      const order = [carol.address, bob.address].sort();
      const resolver: KeyResolver = {
        resolve: async (a) => {
          const i = order.indexOf(a);
          if (i >= 0) await new Promise((r) => setTimeout(r, delays[i]));
          return inner.resolve(a);
        },
      };
      const e = await code(
        sealDocument({ ...baseParams(owner, [owner, carol, bob], { resolver }) }),
      );
      expect((e as LiroError).code).toBe("RECIPIENT_UNRESOLVED");
      expect((e as LiroError).details?.address).toBe(order[0]);
    }
  });
});

describe("mapLimit", () => {
  it("keeps the order of the items, respects the limit and handles an empty list", async () => {
    expect(await mapLimit([], 4, async (x: number) => x)).toEqual([]);
    let inFlight = 0;
    let peak = 0;
    const out = await mapLimit([5, 1, 4, 2, 3, 0], 2, async (n) => {
      inFlight++;
      peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, n));
      inFlight--;
      return n * 10;
    });
    expect(out).toEqual([50, 10, 40, 20, 30, 0]);
    expect(peak).toBe(2);
  });

  it("stops scheduling new work after the first failure", async () => {
    let started = 0;
    await expect(
      mapLimit(
        Array.from({ length: 50 }, (_, i) => i),
        2,
        async (i) => {
          started++;
          if (i === 1) throw new Error("boom");
          await new Promise((r) => setTimeout(r, 2));
          return i;
        },
      ),
    ).rejects.toThrow("boom");
    expect(started).toBeLessThan(10);
  });
});

describe("size limits", () => {
  it("the default limit is the shared 64 MiB", () => {
    expect(FILE_LIMITS.bodyBytes).toBe(64 * 1024 * 1024);
  });

  it("seal refuses a plaintext above maxBodyBytes with BODY_TOO_LARGE, before any lookup", async () => {
    let asked = 0;
    const inner = registry(owner, alice);
    const resolver: KeyResolver = { resolve: async (a) => (asked++, inner.resolve(a)) };
    const e = await code(
      sealDocument({
        ...baseParams(owner, all, {
          resolver,
          plaintext: new Uint8Array(1001),
          maxBodyBytes: 1000,
        }),
      }),
    );
    expect((e as LiroError).code).toBe("BODY_TOO_LARGE");
    expect((e as LiroError).details).toEqual({ size: "1001", limit: "1000" });
    expect(asked).toBe(0);
    await expect(
      sealDocument({
        ...baseParams(owner, all, { plaintext: new Uint8Array(1000), maxBodyBytes: 1000 }),
      }),
    ).resolves.toBeDefined();
  });

  it("open refuses a body above maxBodyBytes (plus the 16-byte tag) with BODY_TOO_LARGE, before any work", async () => {
    const sealed = await sealTo(owner, all, { plaintext: new Uint8Array(500) });
    const e = await code(
      openDocument({ ...openArgs(sealed, alice, owner, all), maxBodyBytes: 499 }),
    );
    expect((e as LiroError).code).toBe("BODY_TOO_LARGE");
    // exactly at the limit still opens
    const ok = await openDocument({ ...openArgs(sealed, alice, owner, all), maxBodyBytes: 500 });
    expect(ok.plaintext).toHaveLength(500);
  });

  it("rejects a nonsense limit instead of silently disabling the check", async () => {
    for (const maxBodyBytes of [Number.NaN, -1, Number.POSITIVE_INFINITY]) {
      const e = await code(sealDocument(baseParams(owner, all, { maxBodyBytes })));
      expect((e as LiroError).code).toBe("INVALID_ARGUMENT");
    }
  });
});
