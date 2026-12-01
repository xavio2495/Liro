import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  gcmDecrypt,
  gcmEncrypt,
  gcmNoble,
  gcmNode,
  gcmWebCrypto,
  NATIVE,
  shake256_32,
  shake256Noble,
  shake256Node,
} from "../src/native.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));
const eq = (a: Uint8Array, b: Uint8Array) => Buffer.from(a).equals(Buffer.from(b));

describe("SHAKE256 (32-byte output): the native path and the JS path are the same function", () => {
  it("matches the published vectors on both paths", () => {
    // FIPS 202 / NIST CAVP: SHAKE256("") and SHAKE256("abc"), first 32 bytes
    const v: Array<[string, string]> = [
      ["", "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"],
      ["616263", "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"],
    ];
    for (const [msg, want] of v) {
      expect(hex(shake256Noble(unhex(msg)))).toBe(want);
      expect(hex(shake256Node(unhex(msg)))).toBe(want);
      expect(hex(shake256_32(unhex(msg)))).toBe(want);
    }
  });

  it("agrees for every length 0..400 (covers the 136-byte rate boundary) and for large inputs", () => {
    for (let n = 0; n <= 400; n++) {
      const d = new Uint8Array(randomBytes(n));
      expect(eq(shake256Node(d), shake256Noble(d)), `length ${n}`).toBe(true);
    }
    for (const n of [135, 136, 137, 271, 272, 273, 4096, 1_048_576, 5_000_001]) {
      const d = new Uint8Array(randomBytes(n));
      expect(eq(shake256Node(d), shake256Noble(d)), `length ${n}`).toBe(true);
    }
  });

  it("the node path is the one used in node", () => {
    expect(NATIVE.node).toBe(true);
  });
});

describe("AES-256-GCM: the node, WebCrypto and JS paths are byte-identical", () => {
  const impls = { node: gcmNode, webcrypto: gcmWebCrypto, noble: gcmNoble } as const;

  it("matches the NIST GCM test vectors (AES-256, test cases 14 and 16) on every path", async () => {
    const cases = [
      {
        key: "00".repeat(32),
        iv: "00".repeat(12),
        aad: "",
        pt: "00".repeat(16),
        ct: "cea7403d4d606b6e074ec5d3baf39d18",
        tag: "d0d1c8a799996bf0265b98b5d48ab919",
      },
      {
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        iv: "cafebabefacedbaddecaf888",
        aad: "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        pt: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        ct: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        tag: "76fc6ece0f4e1768cddf8853bb2d551b",
      },
    ];
    for (const c of cases) {
      for (const [name, impl] of Object.entries(impls)) {
        const out = await impl.encrypt(unhex(c.key), unhex(c.iv), unhex(c.aad), unhex(c.pt));
        expect(hex(out), name).toBe(c.ct + c.tag);
        expect(hex(await impl.decrypt(unhex(c.key), unhex(c.iv), unhex(c.aad), out)), name).toBe(
          c.pt,
        );
      }
    }
  });

  it("all three paths agree on random keys, nonces, aad and sizes, in both directions", async () => {
    for (const size of [0, 1, 15, 16, 17, 31, 32, 33, 1000, 65_536, 1_048_576]) {
      for (const aadLen of [0, 1, 32]) {
        const key = new Uint8Array(randomBytes(32));
        const nonce = new Uint8Array(randomBytes(12));
        const aad = new Uint8Array(randomBytes(aadLen));
        const pt = new Uint8Array(randomBytes(size));
        const ref = await gcmNoble.encrypt(key, nonce, aad, pt);
        expect(
          eq(await gcmNode.encrypt(key, nonce, aad, pt), ref),
          `node enc ${size}/${aadLen}`,
        ).toBe(true);
        expect(
          eq(await gcmWebCrypto.encrypt(key, nonce, aad, pt), ref),
          `web enc ${size}/${aadLen}`,
        ).toBe(true);
        for (const impl of Object.values(impls)) {
          expect(eq(await impl.decrypt(key, nonce, aad, ref), pt), `dec ${size}/${aadLen}`).toBe(
            true,
          );
        }
      }
    }
  });

  it("every path rejects a flipped ciphertext bit, tag bit, aad, nonce, key or a truncated message", async () => {
    const key = new Uint8Array(randomBytes(32));
    const nonce = new Uint8Array(randomBytes(12));
    const aad = new Uint8Array(randomBytes(8));
    const ct = await gcmNoble.encrypt(key, nonce, aad, new Uint8Array(randomBytes(100)));
    const flip = (a: Uint8Array, i: number) => {
      const c = a.slice();
      c[i] = (c[i] as number) ^ 1;
      return c;
    };
    for (const [name, impl] of Object.entries(impls)) {
      await expect(impl.decrypt(key, nonce, aad, flip(ct, 0)), `${name} ct`).rejects.toBeDefined();
      await expect(
        impl.decrypt(key, nonce, aad, flip(ct, ct.length - 1)),
        `${name} tag`,
      ).rejects.toBeDefined();
      await expect(impl.decrypt(key, nonce, flip(aad, 0), ct), `${name} aad`).rejects.toBeDefined();
      await expect(
        impl.decrypt(key, flip(nonce, 0), aad, ct),
        `${name} nonce`,
      ).rejects.toBeDefined();
      await expect(impl.decrypt(flip(key, 0), nonce, aad, ct), `${name} key`).rejects.toBeDefined();
      await expect(
        impl.decrypt(key, nonce, aad, ct.subarray(0, ct.length - 3)),
        `${name} truncated`,
      ).rejects.toBeDefined();
      await expect(
        impl.decrypt(key, nonce, aad, new Uint8Array(5)),
        `${name} too short`,
      ).rejects.toBeDefined();
    }
  });

  it("gcmEncrypt/gcmDecrypt (the fast path chosen at runtime) round-trip and match the JS reference", async () => {
    const key = new Uint8Array(randomBytes(32));
    const nonce = new Uint8Array(randomBytes(12));
    const aad = new Uint8Array(randomBytes(32));
    const pt = new Uint8Array(randomBytes(70_000));
    const a = await gcmEncrypt(key, nonce, aad, pt);
    expect(eq(a, await gcmNoble.encrypt(key, nonce, aad, pt))).toBe(true);
    expect(eq(await gcmDecrypt(key, nonce, aad, a), pt)).toBe(true);
  });
});
