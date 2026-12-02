import { describe, expect, it } from "vitest";
import {
  bytesEqual,
  fixedHeaders,
  fromHex,
  LightReader,
  ProofError,
  parseCommitmentProof,
  verifyStoreProof,
} from "../src/index.js";
import { capture, entry, fixtureSource, header, storeProofOf } from "./support.js";

const ROOMS_CODE_HASH = "5ba947bfa8e26f8a53a1351a0a67d923fee248d8380c4c056b586e6ba20efdd3";
const COUNCIL_CODE_HASH = "5466acd90962c5301e98d4dd412526660f28da268f6f47ca5d7d1dcee27e961b";

describe("proofs captured read-only from diana", () => {
  it("is one state height, with the app hash of the next header", () => {
    expect(capture.header.height).toBe(capture.stateHeight + 1);
    expect(capture.chainId).toBe("qorechain-diana");
    expect(capture.header.appHash).toMatch(/^[0-9a-f]{64}$/);
  });

  for (const e of capture.entries) {
    it(`verifies: ${e.name}`, () => {
      verifyStoreProof(storeProofOf(e), header.appHash);
    });
  }

  it("the code hashes proven are the pinned runtime hashes of the deployed contracts", () => {
    expect(entry("code hash of LiroRooms").value).toBe(ROOMS_CODE_HASH);
    expect(entry("code hash of LiroCouncil").value).toBe(COUNCIL_CODE_HASH);
  });

  it("holds both kinds of proof: presence and absence", () => {
    const kinds = capture.entries.map((e) => parseCommitmentProof(fromHex(e.proofs[0])).kind);
    expect(kinds).toContain("exist");
    expect(kinds).toContain("nonexist");
  });

  it("the EVM RPC's eth_getProof gives the same two proofs as an ABCI query", () => {
    const viaAbci = entry("LiroCouncil slot 2 (threshold)");
    const viaEth = entry("eth_getProof LiroCouncil slot 2");
    expect(viaEth.proofs).toEqual(viaAbci.proofs);
    expect(viaEth.key).toBe(viaAbci.key);
    expect(viaEth.value).toBe(viaAbci.value);
  });
});

describe("a proof that is wrong is refused", () => {
  const present = entry("code hash of LiroRooms");
  const absent = entry("LiroRooms slot of an unknown room (absent)");

  it("against another app hash", () => {
    const wrong = new Uint8Array(header.appHash);
    wrong[0] = (wrong[0] as number) ^ 1;
    expect(() => verifyStoreProof(storeProofOf(present), wrong)).toThrow(ProofError);
  });

  it("for another value", () => {
    const p = storeProofOf(present);
    const v = new Uint8Array(p.value as Uint8Array);
    v[0] = (v[0] as number) ^ 1;
    expect(() => verifyStoreProof({ ...p, value: v }, header.appHash)).toThrow(ProofError);
  });

  it("for another key", () => {
    const p = storeProofOf(present);
    const k = new Uint8Array(p.key);
    k[k.length - 1] = (k[k.length - 1] as number) ^ 1;
    expect(() => verifyStoreProof({ ...p, key: k }, header.appHash)).toThrow(ProofError);
  });

  it("for another store", () => {
    expect(() =>
      verifyStoreProof({ ...storeProofOf(present), store: "pqc" }, header.appHash),
    ).toThrow(ProofError);
  });

  it("claiming a value where the key is absent, and an absence where the key is present", () => {
    const a = storeProofOf(absent);
    expect(() =>
      verifyStoreProof({ ...a, value: fromHex("00".repeat(31) + "01") }, header.appHash),
    ).toThrow(ProofError);
    expect(() =>
      verifyStoreProof({ ...storeProofOf(present), value: null }, header.appHash),
    ).toThrow(ProofError);
  });

  it("an absence proof for the wrong key", () => {
    const a = storeProofOf(absent);
    const k = new Uint8Array(a.key);
    k[k.length - 1] = (k[k.length - 1] as number) ^ 0x80; // far from the neighbours that were proven
    expect(() => verifyStoreProof({ ...a, key: k }, header.appHash)).toThrow(ProofError);
  });

  it("with its two parts swapped, or one part missing", () => {
    const p = storeProofOf(present);
    expect(() =>
      verifyStoreProof({ ...p, proofs: [p.proofs[1], p.proofs[0]] }, header.appHash),
    ).toThrow();
    expect(() =>
      verifyStoreProof({ ...p, proofs: [p.proofs[0], new Uint8Array(0)] }, header.appHash),
    ).toThrow();
  });

  it("when one proof is used for another entry's key", () => {
    const other = storeProofOf(entry("code hash of LiroCouncil"));
    expect(() =>
      verifyStoreProof({ ...storeProofOf(present), proofs: other.proofs }, header.appHash),
    ).toThrow();
  });
});

describe("every single byte of a proof matters", () => {
  /** flip each byte of the proof and require that verification never passes with the claimed value */
  function everyFlip(name: string): { tried: number; passed: number[] } {
    const e = entry(name);
    const base = storeProofOf(e);
    let tried = 0;
    const passed: number[] = [];
    for (let part = 0; part < 2; ++part) {
      const bytes = base.proofs[part] as Uint8Array;
      for (let i = 0; i < bytes.length; ++i) {
        const mutated = new Uint8Array(bytes);
        mutated[i] = (mutated[i] as number) ^ 0x01;
        const proofs: [Uint8Array, Uint8Array] =
          part === 0 ? [mutated, base.proofs[1]] : [base.proofs[0], mutated];
        ++tried;
        try {
          verifyStoreProof({ ...base, proofs }, header.appHash);
          passed.push(part * 100000 + i);
        } catch {
          // refused, as it must be
        }
      }
    }
    return { tried, passed };
  }

  it("a membership proof: no flipped byte verifies", () => {
    const r = everyFlip("LiroCouncil slot 2 (threshold)");
    expect(r.tried).toBeGreaterThan(1000);
    expect(r.passed).toEqual([]);
  });

  it("an absence proof: no flipped byte verifies", () => {
    const r = everyFlip("LiroRooms slot of an unknown room (absent)");
    expect(r.tried).toBeGreaterThan(1000);
    expect(r.passed).toEqual([]);
  });

  it("a registry proof: no flipped byte of the proofs verifies", () => {
    const r = everyFlip("x/pqc account entry of the deployer");
    expect(r.passed).toEqual([]);
  });
});

describe("a reader over a header source and a proof source", () => {
  const reader = new LightReader({
    chainId: capture.chainId,
    headers: fixedHeaders([header]),
    proofs: fixtureSource(),
  });
  const ROOMS = "0xad586c2d03d6e077483e208228511a9c1e0a2c7c";
  const DEPLOYER = "0xacf7cf8d774dd0287c76a944a669c44f89321d7f";

  it("reads a code hash and an empty one", async () => {
    const r = await reader.codeHash(ROOMS, capture.stateHeight);
    expect(Buffer.from(r.value as Uint8Array).toString("hex")).toBe(ROOMS_CODE_HASH);
    expect(r.stateHeight).toBe(capture.stateHeight);
    expect(bytesEqual(r.appHash, header.appHash)).toBe(true);
    const none = await reader.codeHash(
      "0x00000000000000000000000000000000000000a1",
      capture.stateHeight,
    );
    expect(none.value).toBeNull();
  });

  it("reads a storage word, zero where the slot is proven empty", async () => {
    const council = "0x9198aa824f59a5db0ed31aacbd522882706067f2";
    const slot2 = new Uint8Array(32);
    slot2[31] = 2;
    const w = await reader.storageWord(council, slot2, capture.stateHeight);
    expect(Buffer.from(w.value).toString("hex")).toBe(`${"00".repeat(31)}02`); // threshold 2 of 3
    const empty = new Uint8Array(32);
    empty.set(fromHex("00".repeat(28) + "deadbeef"), 0);
    const e = await reader.storageWord(
      ROOMS,
      fromHex(`${"00".repeat(28)}deadbeef`),
      capture.stateHeight,
    );
    expect(e.value).toEqual(new Uint8Array(32));
  });

  it("reads the registry: the KEM and the ML-DSA entries of the deployer, and an absent one", async () => {
    const kem = await reader.pqcKem(DEPLOYER, capture.stateHeight);
    expect(kem.value?.algorithmId).toBe(2);
    expect(kem.value?.publicKey.length).toBe(1568); // ML-KEM-1024
    const acct = await reader.pqcAccount(DEPLOYER, capture.stateHeight);
    expect(acct.value?.publicKey.length).toBeGreaterThan(2000); // ML-DSA-87
    const none = await reader.pqcKem(
      "0x00000000000000000000000000000000000000a1",
      capture.stateHeight,
    );
    expect(none.value).toBeNull();
  });

  it("refuses a header of another chain, another height, or one the header source cannot vouch for", async () => {
    const other = new LightReader({
      chainId: "qorechain-vladi",
      headers: fixedHeaders([header]),
      proofs: fixtureSource(),
    });
    await expect(other.codeHash(ROOMS, capture.stateHeight)).rejects.toThrow(/chain/);
    const late = new LightReader({
      chainId: capture.chainId,
      headers: fixedHeaders([{ ...header, height: header.height + 5 }]),
      proofs: fixtureSource(),
    });
    await expect(late.codeHash(ROOMS, capture.stateHeight)).rejects.toThrow();
  });

  it("refuses a lying proof source: a proof for another key, or a value that the proof does not hold", async () => {
    const liar = new LightReader({
      chainId: capture.chainId,
      headers: fixedHeaders([header]),
      proofs: {
        async storeProof(store, key, height) {
          const honest = await fixtureSource().storeProof(store, key, height);
          const v = new Uint8Array(honest.value ?? new Uint8Array(32));
          v[0] = (v[0] as number) ^ 1;
          return { ...honest, value: v };
        },
      },
    });
    await expect(liar.codeHash(ROOMS, capture.stateHeight)).rejects.toThrow(ProofError);
    const swap = new LightReader({
      chainId: capture.chainId,
      headers: fixedHeaders([header]),
      proofs: {
        // always answers with the proof of the Council's code hash
        async storeProof(_store, _key, height) {
          return fixtureSource().storeProof(
            "evm",
            fromHex(entry("code hash of LiroCouncil").key),
            height,
          );
        },
      },
    });
    await expect(swap.codeHash(ROOMS, capture.stateHeight)).rejects.toThrow(ProofError);
  });
});
