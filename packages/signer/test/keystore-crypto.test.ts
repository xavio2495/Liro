import * as nodeCrypto from "node:crypto";
import { createCipheriv, createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { hash as envelopeHash } from "../../envelope/src/encoding.js";
import { SignerError } from "../src/config.js";
import {
  checkKdf,
  decryptKeystore,
  encryptKeystore,
  H,
  KDF_CEILING,
  KDF_DEFAULT,
  KDF_FLOOR,
  type KdfParams,
  type KeystoreFile,
  keystoreAad,
  parseKeystoreFile,
} from "../src/keystore/crypto.js";

// Cheap parameters for tests ONLY (the file would be refused by a production reader without allowWeakKdf).
const WEAK: KdfParams = { alg: "argon2id", m: 1024, t: 1, p: 1 };
const NET = "qorechain-diana";
const ADDR = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
const PLAIN = new TextEncoder().encode('{"hello":"keystore"}');
const SALT = Uint8Array.from({ length: 16 }, (_, i) => i);
const NONCE = Uint8Array.from({ length: 12 }, (_, i) => 0xa0 + i);

const code = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};
const make = (over: { passphrase?: string } = {}): KeystoreFile =>
  encryptKeystore(PLAIN, over.passphrase ?? "correct horse", NET, ADDR, {
    kdf: WEAK,
    salt: SALT,
    nonce: NONCE,
    allowWeakKdf: true,
  });
const open = (f: KeystoreFile, pass = "correct horse") =>
  decryptKeystore(f, pass, { allowWeakKdf: true });

// biome-ignore lint/suspicious/noExplicitAny: argon2Sync is missing from the pinned @types/node
const argon2Sync = (nodeCrypto as any).argon2Sync as (
  a: string,
  p: Record<string, unknown>,
) => Buffer;

describe("primitives behave as specified", () => {
  it("Argon2id matches the RFC 9106 section 5.3 test vector (guards against a runtime change)", () => {
    const tag = argon2Sync("argon2id", {
      message: Buffer.alloc(32, 0x01),
      nonce: Buffer.alloc(16, 0x02),
      secret: Buffer.alloc(8, 0x03),
      associatedData: Buffer.alloc(12, 0x04),
      parallelism: 4,
      tagLength: 32,
      memory: 32,
      passes: 3,
    });
    expect(tag.toString("hex")).toBe(
      "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
    );
  });

  it("H is the envelope's hash, byte for byte (same framing, same SHAKE256)", () => {
    const f1 = Buffer.from("alpha");
    const f2 = Buffer.alloc(8, 7);
    expect(Buffer.from(H("liro/v2/keystore", f1, f2)).toString("hex")).toBe(
      Buffer.from(envelopeHash("liro/v2/keystore", f1, f2)).toString("hex"),
    );
    expect(H("liro/v2/keystore", f1)).not.toEqual(H("liro/v2/other", f1));
  });
});

describe("known-answer vector: recomputed here step by step with raw node:crypto", () => {
  it("encryptKeystore with a fixed salt, nonce and test parameters equals the hand-computed file", () => {
    const f = make();
    // 1. KEK = Argon2id(NFKC(passphrase), salt, m, t, p) -> 32 bytes
    const kek = argon2Sync("argon2id", {
      message: Buffer.from("correct horse".normalize("NFKC")),
      nonce: SALT,
      parallelism: 1,
      tagLength: 32,
      memory: 1024,
      passes: 1,
    });
    // 2. AAD = SHAKE256(str("liro/v2/keystore") || framed fields...)
    const u32 = (n: number) => {
      const b = Buffer.alloc(4);
      b.writeUInt32BE(n);
      return b;
    };
    const u64 = (n: number) => {
      const b = Buffer.alloc(8);
      b.writeBigUInt64BE(BigInt(n));
      return b;
    };
    const fr = (b: Uint8Array) => Buffer.concat([u32(b.length), b]);
    const aad = createHash("shake256", { outputLength: 32 })
      .update(
        Buffer.concat([
          fr(Buffer.from("liro/v2/keystore")),
          fr(Buffer.from("v1")),
          fr(Buffer.from(NET)),
          fr(Buffer.from(ADDR)),
          fr(Buffer.from("argon2id")),
          fr(u64(1024)),
          fr(u64(1)),
          fr(u64(1)),
          fr(SALT),
        ]),
      )
      .digest();
    // 3. AES-256-GCM
    const c = createCipheriv("aes-256-gcm", kek, NONCE, { authTagLength: 16 });
    c.setAAD(aad);
    const ct = Buffer.concat([c.update(PLAIN), c.final(), c.getAuthTag()]);
    expect(f.ct).toBe(ct.toString("base64"));
    expect(f.kdf).toEqual({
      alg: "argon2id",
      m: 1024,
      t: 1,
      p: 1,
      salt: Buffer.from(SALT).toString("base64"),
    });
    expect(f.cipher).toEqual({ alg: "AES-256-GCM", nonce: Buffer.from(NONCE).toString("base64") });
    expect(Buffer.from(keystoreAad(NET, ADDR, WEAK, SALT))).toEqual(aad);
  });

  it("frozen vector: the exact ciphertext of the test keystore (a change here is a format change)", () => {
    expect(make().ct).toMatchSnapshot();
  });
});

describe("round trip and the failure that cannot be told apart", () => {
  it("opens with the right passphrase and returns the plaintext", () => {
    expect(Buffer.from(open(make())).toString()).toBe('{"hello":"keystore"}');
  });

  it("the passphrase is NFKC-normalised: composed and decomposed forms open the same file", () => {
    const f = make({ passphrase: "café" });
    expect(Buffer.from(open(f, "café")).length).toBe(PLAIN.length);
  });

  it("a wrong passphrase, and a damaged file, both say the same thing and nothing partial is returned", () => {
    expect(code(() => open(make(), "wrong"))).toBe("KEYSTORE_DECRYPT_FAILED");
    const f = make();
    const ct = Buffer.from(f.ct, "base64");
    ct[0] = (ct[0] ?? 0) ^ 1;
    expect(code(() => open({ ...f, ct: ct.toString("base64") }))).toBe("KEYSTORE_DECRYPT_FAILED");
  });

  it("an empty passphrase is refused up front", () => {
    expect(code(() => make({ passphrase: "" }))).toBe("INVALID_ARGUMENT");
  });

  it("two encryptions of the same plaintext use fresh salt and nonce and give different files", () => {
    const a = encryptKeystore(PLAIN, "p", NET, ADDR, { kdf: WEAK, allowWeakKdf: true });
    const b = encryptKeystore(PLAIN, "p", NET, ADDR, { kdf: WEAK, allowWeakKdf: true });
    expect(a.ct).not.toBe(b.ct);
    expect(a.kdf.salt).not.toBe(b.kdf.salt);
    expect(a.cipher.nonce).not.toBe(b.cipher.nonce);
  });
});

describe("every field is authenticated: editing any of them fails to decrypt", () => {
  const f = make();
  const edits: Array<[string, (x: KeystoreFile) => KeystoreFile]> = [
    ["network", (x) => ({ ...x, network: "qorechain-vladi" })],
    ["address", (x) => ({ ...x, address: "qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94" })],
    ["kdf.m", (x) => ({ ...x, kdf: { ...x.kdf, m: 2048 } })],
    ["kdf.t", (x) => ({ ...x, kdf: { ...x.kdf, t: 2 } })],
    ["kdf.p", (x) => ({ ...x, kdf: { ...x.kdf, p: 2 } })],
    [
      "kdf.salt",
      (x) => ({ ...x, kdf: { ...x.kdf, salt: Buffer.alloc(16, 9).toString("base64") } }),
    ],
    [
      "cipher.nonce",
      (x) => ({ ...x, cipher: { ...x.cipher, nonce: Buffer.alloc(12, 9).toString("base64") } }),
    ],
  ];
  it.each(edits)("%s", (_n, edit) => {
    expect(code(() => open(edit(f)))).toBe("KEYSTORE_DECRYPT_FAILED");
  });

  it("every single bit of the ciphertext and tag matters", () => {
    const ct = Buffer.from(f.ct, "base64");
    for (let i = 0; i < ct.length; i++) {
      const flipped = Buffer.from(ct);
      flipped[i] = (flipped[i] ?? 0) ^ 0x80;
      expect(
        code(() => open({ ...f, ct: flipped.toString("base64") })),
        `byte ${i}`,
      ).toBe("KEYSTORE_DECRYPT_FAILED");
    }
  });

  it("truncation and extension fail", () => {
    const ct = Buffer.from(f.ct, "base64");
    expect(code(() => open({ ...f, ct: ct.subarray(0, ct.length - 1).toString("base64") }))).toBe(
      "KEYSTORE_DECRYPT_FAILED",
    );
    expect(
      code(() => open({ ...f, ct: Buffer.concat([ct, Buffer.from([0])]).toString("base64") })),
    ).toBe("KEYSTORE_DECRYPT_FAILED");
    expect(code(() => open({ ...f, ct: Buffer.alloc(8).toString("base64") }))).toBe(
      "KEYSTORE_CORRUPT",
    );
  });
});

describe("the file is untrusted input: parameters are checked BEFORE any work", () => {
  it("the production defaults are inside the accepted range", () => {
    expect(() => checkKdf({ ...KDF_DEFAULT })).not.toThrow();
    expect(KDF_DEFAULT.m).toBe(262_144);
  });

  it("weak parameters are refused unless a test says otherwise", () => {
    expect(code(() => checkKdf(WEAK))).toBe("KEYSTORE_WEAK_KDF");
    expect(code(() => checkKdf(WEAK, true))).toBeUndefined();
    expect(
      code(() => open({ ...make(), kdf: { ...make().kdf } }, "correct horse")),
    ).toBeUndefined();
    expect(
      code(() => decryptKeystore(make(), "correct horse")), // no allowWeakKdf
    ).toBe("KEYSTORE_WEAK_KDF");
  });

  it("a hostile memory or time parameter is refused at once, without allocating", () => {
    const t0 = Date.now();
    const bad = make();
    for (const kdf of [
      { ...bad.kdf, m: KDF_CEILING.m + 1 },
      { ...bad.kdf, m: 2 ** 31 },
      { ...bad.kdf, t: KDF_CEILING.t + 1 },
      { ...bad.kdf, p: KDF_CEILING.p + 1 },
    ]) {
      expect(code(() => decryptKeystore({ ...bad, kdf }, "x", { allowWeakKdf: true }))).toBe(
        "KEYSTORE_CORRUPT",
      );
    }
    expect(Date.now() - t0).toBeLessThan(500);
    expect(KDF_FLOOR.m).toBeLessThanOrEqual(KDF_DEFAULT.m);
  });

  it("zero, negative, fractional, non-numeric, other algorithms and inconsistent parameters are refused", () => {
    for (const kdf of [
      { alg: "argon2id", m: 0, t: 1, p: 1 },
      { alg: "argon2id", m: -5, t: 1, p: 1 },
      { alg: "argon2id", m: 1.5, t: 1, p: 1 },
      { alg: "argon2id", m: "1024", t: 1, p: 1 },
      { alg: "argon2d", m: 1024, t: 1, p: 1 },
      { alg: "argon2id", m: 4, t: 1, p: 2 }, // memory below 8 KiB per lane
    ]) {
      expect(
        code(() => checkKdf(kdf as unknown as KdfParams, true)),
        JSON.stringify(kdf),
      ).toBe("KEYSTORE_CORRUPT");
    }
  });

  it("malformed files are KEYSTORE_CORRUPT, never a crash", () => {
    const good = make();
    for (const bad of [
      null,
      "x",
      [],
      {},
      { ...good, v: 2 },
      { ...good, network: 1 },
      { ...good, kdf: undefined },
      { ...good, kdf: { ...good.kdf, salt: "%%%" } },
      { ...good, kdf: { ...good.kdf, salt: Buffer.alloc(8).toString("base64") } },
      { ...good, cipher: { alg: "AES-128-GCM", nonce: good.cipher.nonce } },
      { ...good, cipher: { alg: "AES-256-GCM", nonce: "AA==" } },
      { ...good, ct: 5 },
    ]) {
      expect(
        code(() => parseKeystoreFile(bad, true)),
        JSON.stringify(bad)?.slice(0, 60),
      ).toBe("KEYSTORE_CORRUPT");
    }
  });
});
