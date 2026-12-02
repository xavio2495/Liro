import { describe, expect, it } from "vitest";
import {
  bytesToHex,
  fixedHeaders,
  fromHex,
  LightReader,
  ProofError,
  type ProofSource,
  rpcProofSource,
  type StoreProof,
} from "../src/index.js";
import { capture, entry, fixtureSource, header, storeProofOf } from "./support.js";

const COUNCIL = "0x9198aa824f59a5db0ed31aacbd522882706067f2";
const ROOMS = "0xad586c2d03d6e077483e208228511a9c1e0a2c7c";
const slot = (n: bigint): Uint8Array => fromHex(n.toString(16).padStart(64, "0"));
const SLOT0 = slot(0n);
const SLOT2 = slot(2n);
const ABSENT = slot(0xdeadbeefn);

/** a proof source that can batch and counts what it is asked */
function counting(
  over?: (p: StoreProof, i: number) => StoreProof,
): ProofSource & { single: number; batches: number[] } {
  const base = fixtureSource();
  const src = {
    single: 0,
    batches: [] as number[],
    storeProof: async (store: string, key: Uint8Array, height: number) => {
      src.single++;
      return base.storeProof(store, key, height);
    },
    evmStorageProofs: async (address: string, slots: readonly Uint8Array[], height: number) => {
      src.batches.push(slots.length);
      const out = await Promise.all(
        slots.map((s) =>
          base.storeProof("evm", fromHex(`02${address.slice(2)}${bytesToHex(s)}`), height),
        ),
      );
      return over ? out.map(over) : out;
    },
  };
  return src;
}

const reader = (proofs: ProofSource) =>
  new LightReader({ chainId: capture.chainId, headers: fixedHeaders([header]), proofs });

describe("storage words proven in one request", () => {
  it("several words of one contract go out as one batch, each verified on its own", async () => {
    const src = counting();
    const got = await reader(src).storageWords(COUNCIL, [SLOT0, SLOT2], capture.stateHeight);
    expect(src.batches).toEqual([2]);
    expect(src.single).toBe(0);
    expect(bytesToHex(got[0]?.value as Uint8Array)).toBe(
      entry("LiroCouncil slot 0 (owner count)").value,
    );
    expect(bytesToHex(got[1]?.value as Uint8Array)).toBe(
      entry("LiroCouncil slot 2 (threshold)").value,
    );
  });

  it("a source that cannot batch is read word by word, with the same answers", async () => {
    let calls = 0;
    const base = fixtureSource();
    const plain: ProofSource = {
      storeProof: async (s, k, h) => {
        calls++;
        return base.storeProof(s, k, h);
      },
    };
    const got = await reader(plain).storageWords(COUNCIL, [SLOT0, SLOT2], capture.stateHeight);
    expect(calls).toBe(2);
    expect(got.length).toBe(2);
  });

  it("one forged word in a batch fails the whole read", async () => {
    const src = counting((p, i) => (i === 1 ? { ...p, value: fromHex("11".repeat(32)) } : p));
    await expect(
      reader(src).storageWords(COUNCIL, [SLOT0, SLOT2], capture.stateHeight),
    ).rejects.toThrow(ProofError);
  });

  it("proofs in the wrong order are refused: each is checked against the slot that was asked for", async () => {
    const src = counting();
    const swapped = {
      ...src,
      evmStorageProofs: async (a: string, s: readonly Uint8Array[], h: number) =>
        (
          await (src.evmStorageProofs as NonNullable<ProofSource["evmStorageProofs"]>)(a, s, h)
        ).reverse(),
    };
    await expect(
      reader(swapped).storageWords(COUNCIL, [SLOT0, SLOT2], capture.stateHeight),
    ).rejects.toThrow(ProofError);
  });

  it("a proven-empty slot reads as zero inside a batch", async () => {
    const src = counting();
    const got = await reader(src).storageWords(ROOMS, [ABSENT], capture.stateHeight);
    expect(got[0]?.value).toEqual(new Uint8Array(32));
  });

  it("the slot reader sends reads asked for together as one request, caches them, and retries a failed one", async () => {
    const src = counting();
    const read = reader(src).slotReader(COUNCIL, capture.stateHeight);
    const [a, b] = await Promise.all([read(SLOT0), read(SLOT2)]);
    expect(src.batches).toEqual([2]);
    expect(a).toBe(3n);
    expect(b).toBe(2n);
    await read(SLOT0); // cached
    expect(src.batches).toEqual([2]);

    let fail = true;
    const flaky: ProofSource = {
      ...counting(),
      evmStorageProofs: async (...args) => {
        if (fail) {
          fail = false;
          throw new Error("node hiccup");
        }
        return counting().evmStorageProofs?.(...args) as Promise<StoreProof[]>;
      },
    };
    const r2 = reader(flaky).slotReader(COUNCIL, capture.stateHeight);
    await expect(r2(SLOT0)).rejects.toThrow(/hiccup/);
    expect(await r2(SLOT0)).toBe(3n);
  });
});

describe("the RPC proof source batches through eth_getProof", () => {
  it("one POST for several slots, with the block number in hex", async () => {
    const posts: { method: string; params: unknown[] }[] = [];
    const fake = (async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body));
      posts.push(body);
      const slots = body.params[1] as string[];
      const storageProof = slots.map((s) => {
        const e = capture.entries.find(
          (x) => x.via === "eth_getProof" && x.slot === s.replace(/^0x/, ""),
        );
        if (!e) throw new Error("not in the fixture");
        return {
          key: s,
          value: e.value ? `0x${e.value}` : "0x0",
          proof: e.proofs.map((p) => `0x${p}`),
        };
      });
      return Response.json({ result: { storageProof } });
    }) as unknown as typeof fetch;
    const src = rpcProofSource({
      cometRpc: "https://c.example",
      evmRpc: "https://e.example",
      fetch: fake,
    });
    const proofs = await src.evmStorageProofs?.(COUNCIL, [SLOT0, SLOT2], capture.stateHeight);
    expect(posts.length).toBe(1);
    expect(posts[0]?.method).toBe("eth_getProof");
    expect(posts[0]?.params[2]).toBe(`0x${capture.stateHeight.toString(16)}`);
    expect(proofs?.length).toBe(2);
    expect(storeProofOf(entry("eth_getProof LiroCouncil slot 2")).key).toEqual(proofs?.[1]?.key);
  });

  it("is absent without an EVM endpoint, and refuses a short answer", async () => {
    expect(rpcProofSource({ cometRpc: "https://c.example" }).evmStorageProofs).toBeUndefined();
    const short = (async () =>
      Response.json({ result: { storageProof: [] } })) as unknown as typeof fetch;
    const src = rpcProofSource({
      cometRpc: "https://c.example",
      evmRpc: "https://e.example",
      fetch: short,
    });
    await expect(src.evmStorageProofs?.(COUNCIL, [SLOT0], 1)).rejects.toThrow(/one proof per slot/);
  });
});
