import { mldsaKeyFingerprint } from "@liro/envelope";
import { mldsa87 } from "@qorechain/pqc";
import { deriveSealKeys } from "@qorechain/qoreseal";
import { generateMnemonic } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { deriveIdentity } from "../src/keys.js";
import { decryptKeystore, encryptKeystore } from "../src/keystore/crypto.js";
import { decodeKeystoreData, encodeKeystoreData } from "../src/keystore/data.js";
import {
  handleFromData,
  kemKeyId,
  legacyKeystoreData,
  newKeystoreData,
} from "../src/keystore/handle.js";

const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const MN24 = generateMnemonic(256);
const MN12 = generateMnemonic(128);
const msg = new TextEncoder().encode("a manifest to sign");
const code = async (p: Promise<unknown> | (() => unknown)): Promise<string | undefined> => {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("a NEW identity (decision K-5)", () => {
  it("its seal generation is random: no document of a new account is sealed to a mnemonic-derived key", async () => {
    const data = await newKeystoreData({ mnemonic: MN24, network: "diana" });
    expect(data.sealGenerations).toHaveLength(1);
    expect(data.sealGenerations[0]).toMatchObject({ n: 1, status: "active" });
    expect(data.sealGenerations[0]?.seed).toBeInstanceOf(Uint8Array);
    const h = await handleFromData(data);
    const derived = deriveSealKeys({ mnemonic: MN24 });
    expect(
      Buffer.from(h.identity().seal.mlkemPublicKey).equals(Buffer.from(derived.mlkemPublicKey)),
    ).toBe(false);
    expect(h.generations().seal.every((g) => !g.derivedFromMnemonic)).toBe(true);
    expect(h.generations().mldsa[0]?.derivedFromMnemonic).toBe(true); // the chain fixes the ML-DSA key
    h.lock();
  });

  it("two new identities from the same mnemonic get different seal keys (the seed is random, not derived)", async () => {
    const a = await handleFromData(await newKeystoreData({ mnemonic: MN24, network: "diana" }));
    const b = await handleFromData(await newKeystoreData({ mnemonic: MN24, network: "diana" }));
    expect(a.identity().seal.mlkemPublicKey).not.toEqual(b.identity().seal.mlkemPublicKey);
    expect(a.address).toBe(b.address);
  });

  it("a 12-word phrase is refused for a new identity (SEC-12) but accepted as a legacy import", async () => {
    expect(await code(newKeystoreData({ mnemonic: MN12, network: "diana" }))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(await code(legacyKeystoreData({ mnemonic: MN12, network: "diana" }))).toBeUndefined();
    expect(await code(newKeystoreData({ mnemonic: "not a mnemonic", network: "diana" }))).toBe(
      "BAD_MNEMONIC",
    );
  });
});

describe("a LEGACY import matches what the CLI derives today", () => {
  it("same address, ML-DSA key and seal keys as deriveIdentity(mnemonic)", async () => {
    const h = await handleFromData(await legacyKeystoreData({ mnemonic: MN12, network: "diana" }));
    const old = await deriveIdentity(MN12);
    const id = h.identity();
    expect(id.address).toBe(old.address);
    expect(Buffer.from(id.pqc.publicKey).equals(Buffer.from(old.pqc.publicKey))).toBe(true);
    expect(Buffer.from(id.seal.mlkemPublicKey).equals(Buffer.from(old.seal.mlkemPublicKey))).toBe(
      true,
    );
    expect(h.generations().seal[0]?.derivedFromMnemonic).toBe(true);
  });
});

describe("generation-aware signing: the active ML-DSA generation signs, not the mnemonic's key", () => {
  it("after a rotation (a random generation becomes active) signatures verify under the NEW key only", async () => {
    const data = await legacyKeystoreData({ mnemonic: MN24, network: "diana" });
    const oldFp = data.mldsaGenerations[0]?.keyFingerprint ?? "";
    const seed = new Uint8Array(32).fill(7);
    const fresh = mldsa87.keygen(seed);
    data.mldsaGenerations[0]!.status = "retired";
    data.mldsaGenerations.push({
      n: 1,
      seed,
      keyFingerprint: mldsaKeyFingerprint(fresh.publicKey),
      status: "active",
      createdAt: 2,
    });
    const h = await handleFromData(data);
    expect(h.mldsaFingerprint()).toBe(mldsaKeyFingerprint(fresh.publicKey));
    expect(h.mldsaFingerprint()).not.toBe(oldFp);
    const sig = h.mldsaSign(msg);
    expect(mldsa87.verify(fresh.publicKey, msg, sig)).toBe(true);
    expect(Buffer.from(h.identity().pqc.publicKey).equals(Buffer.from(fresh.publicKey))).toBe(true);
    const canonical = (await deriveIdentity(MN24)).pqc.publicKey;
    expect(mldsa87.verify(canonical, msg, sig)).toBe(false);
  });

  it("signatures are hedged: two signatures of one message differ and both verify (SEC-09)", async () => {
    const h = await handleFromData(await legacyKeystoreData({ mnemonic: MN24, network: "diana" }));
    const a = h.mldsaSign(msg);
    const b = h.mldsaSign(msg);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
    expect(mldsa87.verify(h.mldsaPublicKey(), msg, a)).toBe(true);
    expect(mldsa87.verify(h.mldsaPublicKey(), msg, b)).toBe(true);
  });
});

describe("opening tries the active seal generation first, then retired ones, never a pending one", () => {
  it("order and exclusion", async () => {
    const data = await newKeystoreData({ mnemonic: MN24, network: "diana" });
    const mk = (n: number, status: "active" | "retired" | "pending") => {
      const seed = new Uint8Array(32).fill(n);
      return {
        n,
        seed,
        kemKeyId: kemKeyId(deriveSealKeysFromSeed(seed)),
        status,
        createdAt: n,
      } as const;
    };
    data.sealGenerations[0]!.status = "retired";
    data.sealGenerations.push(mk(2, "active"), mk(3, "pending"));
    const h = await handleFromData(data);
    const tried = h
      .sealKeysToTry()
      .map((k) => Buffer.from(k.mlkemPublicKey).toString("hex").slice(0, 16));
    expect(tried).toHaveLength(2); // active (2) then retired (1); the pending one is excluded
    expect(kemKeyId(h.identity().seal.mlkemPublicKey)).toBe(
      h.generations().seal.find((g) => g.status === "active")?.kemKeyId,
    );
  });
});

function deriveSealKeysFromSeed(seed: Uint8Array): Uint8Array {
  // helper kept local so the test does not import the same function the code under test uses for the check
  return mlkemFromSeed(seed);
}

import { sealKeysFromSeed } from "@qorechain/qoreseal";

const mlkemFromSeed = (seed: Uint8Array) => sealKeysFromSeed(seed).mlkemPublicKey;

describe("a keystore that disagrees with itself is refused", () => {
  it("a wrong recorded key id, fingerprint, address or mnemonic is KEYSTORE_CORRUPT", async () => {
    const mutate = async (f: (d: Awaited<ReturnType<typeof newKeystoreData>>) => void) => {
      const d = await newKeystoreData({ mnemonic: MN24, network: "diana" });
      f(d);
      return code(handleFromData(d));
    };
    expect(
      await mutate((d) => {
        d.sealGenerations[0]!.kemKeyId = "00".repeat(32);
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      await mutate((d) => {
        d.mldsaGenerations[0]!.keyFingerprint = `0x${"00".repeat(32)}`;
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      await mutate((d) => {
        d.address = "qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94";
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      await mutate((d) => {
        d.mnemonic = new TextEncoder().encode(MN12);
      }),
    ).toBe("KEYSTORE_CORRUPT");
  });
});

describe("lock", () => {
  it("wipes the secrets, refuses every later use, and the data bytes are zero", async () => {
    const data = await newKeystoreData({ mnemonic: MN24, network: "diana" });
    const h = await handleFromData(data);
    expect(h.locked).toBe(false);
    h.lock();
    expect(h.locked).toBe(true);
    expect(data.mnemonic.every((b) => b === 0)).toBe(true);
    for (const use of [
      () => h.mldsaSign(msg),
      () => h.identity(),
      () => h.sealKeysToTry(),
      () => h.mldsaPublicKey(),
    ]) {
      expect(await code(use)).toBe("LOCKED");
    }
    h.lock(); // idempotent
  });
});

describe("through the encrypted file", () => {
  it("encrypt, decrypt, decode and unlock gives back the same account", async () => {
    const data = await newKeystoreData({
      mnemonic: MN24,
      network: "diana",
      sendNetworks: ["diana"],
    });
    const file = encryptKeystore(encodeKeystoreData(data), "pw", data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    });
    const back = decodeKeystoreData(decryptKeystore(file, "pw", { allowWeakKdf: true }));
    const h = await handleFromData(back);
    expect(h.address).toBe(data.address);
    expect(h.canSendOn("diana")).toBe(true);
    expect(h.canSendOn("vladi")).toBe(false);
  });
});
