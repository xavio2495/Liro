import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import {
  decodeKeystoreData,
  encodeKeystoreData,
  type KeystoreData,
  validateKeystoreData,
  zeroiseKeystoreData,
} from "../src/keystore/data.js";
import { readKeystoreFile, writeKeystoreFile } from "../src/keystore/file.js";

const ADDR = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const seed = (b: number) => new Uint8Array(32).fill(b);
const sample = (): KeystoreData => ({
  v: 1,
  network: "diana",
  address: ADDR,
  mnemonic: new TextEncoder().encode("abandon ".repeat(23) + "art"),
  sealGenerations: [
    { n: 1, seed: seed(1), kemKeyId: "ab".repeat(32), status: "active", createdAt: 1 },
    { n: 0, seed: null, kemKeyId: "cd".repeat(32), status: "retired", createdAt: 0 },
  ],
  mldsaGenerations: [
    { n: 0, seed: null, keyFingerprint: `0x${"ef".repeat(32)}`, status: "active", createdAt: 0 },
  ],
  counters: { deviceListSeq: 0, rotationSeq: 0, cardSeq: 0 },
  sendNetworks: ["diana"],
  createdAt: 1_764_000_000,
});
const code = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("keystore data", () => {
  it("round-trips through the encoding, including a mnemonic-derived (null seed) generation", () => {
    const back = decodeKeystoreData(encodeKeystoreData(sample()));
    // decoding fills in the optional certificate list (empty) so callers never see undefined
    expect(back).toEqual({ ...sample(), rotationCerts: [] });
    expect(back.sealGenerations[1]?.seed).toBeNull();
  });

  it("enforces exactly one active generation, at most one pending, unique numbers, at most one mnemonic-derived", () => {
    const mut = (f: (d: KeystoreData) => void) => {
      const d = sample();
      f(d);
      return code(() => validateKeystoreData(d));
    };
    expect(
      mut((d) => {
        d.sealGenerations[1]!.status = "active";
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.sealGenerations[0]!.status = "retired";
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.sealGenerations[1]!.n = 1;
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.sealGenerations[0]!.seed = null;
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.mldsaGenerations[0]!.status = "pending";
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.sealGenerations[1]!.status = "pending";
        d.sealGenerations.push({
          n: 2,
          seed: seed(2),
          kemKeyId: "aa".repeat(32),
          status: "pending",
          createdAt: 2,
        });
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(mut(() => {})).toBeUndefined();
  });

  it("rejects bad addresses, networks, counters, ids and seeds", () => {
    const mut = (f: (d: KeystoreData) => void) => {
      const d = sample();
      f(d);
      return code(() => validateKeystoreData(d));
    };
    expect(
      mut((d) => {
        d.address = "qor1short";
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.network = "Diana!";
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.counters.cardSeq = -1;
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.sealGenerations[0]!.kemKeyId = "xyz";
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.mldsaGenerations[0]!.keyFingerprint = "0x12";
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.sealGenerations[0]!.seed = new Uint8Array(31);
      }),
    ).toBe("KEYSTORE_CORRUPT");
    expect(
      mut((d) => {
        d.sendNetworks = ["diana", "diana"];
      }),
    ).toBe("KEYSTORE_CORRUPT");
  });

  it("decoding refuses non-JSON, invalid UTF-8 and structurally wrong input without crashing", () => {
    for (const bytes of [
      new Uint8Array([0xff, 0xfe]),
      new TextEncoder().encode("{"),
      new TextEncoder().encode("[]"),
      new TextEncoder().encode('{"v":1}'),
    ]) {
      expect(code(() => decodeKeystoreData(bytes))).toBe("KEYSTORE_CORRUPT");
    }
  });

  it("zeroise wipes the mnemonic and every seed", () => {
    const d = sample();
    zeroiseKeystoreData(d);
    expect(d.mnemonic.every((b) => b === 0)).toBe(true);
    expect(d.sealGenerations[0]?.seed?.every((b) => b === 0)).toBe(true);
  });
});

describe("keystore file", () => {
  const root = mkdtempSync(join(tmpdir(), "liro-ks-"));
  afterAll(() => rmSync(root, { recursive: true, force: true }));
  const file = () =>
    encryptKeystore(encodeKeystoreData(sample()), "pw", "diana", ADDR, {
      kdf: WEAK,
      allowWeakKdf: true,
    });

  it("writes a private file in a private directory, leaves no temporary file, and reads it back", () => {
    const path = join(root, "a", "keystore.json");
    writeKeystoreFile(path, file());
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(statSync(join(root, "a")).mode & 0o777).toBe(0o700);
    expect(readdirSync(join(root, "a"))).toEqual(["keystore.json"]);
    expect(readKeystoreFile(path, { allowWeakKdf: true }).address).toBe(ADDR);
  });

  it("refuses to overwrite unless asked (init must not destroy a keystore)", () => {
    const path = join(root, "b", "keystore.json");
    writeKeystoreFile(path, file());
    expect(code(() => writeKeystoreFile(path, file()))).toBe("EXISTS");
    expect(code(() => writeKeystoreFile(path, file(), { overwrite: true }))).toBeUndefined();
  });

  it("refuses to read a keystore other users can read or write, and a directory, and a missing file", () => {
    const path = join(root, "c", "keystore.json");
    writeKeystoreFile(path, file());
    chmodSync(path, 0o644);
    expect(code(() => readKeystoreFile(path, { allowWeakKdf: true }))).toBe("KEYSTORE_PERMISSIONS");
    chmodSync(path, 0o640);
    expect(code(() => readKeystoreFile(path, { allowWeakKdf: true }))).toBe("KEYSTORE_PERMISSIONS");
    expect(code(() => readKeystoreFile(join(root, "c"), { allowWeakKdf: true }))).toBe(
      "KEYSTORE_PERMISSIONS",
    );
    expect(code(() => readKeystoreFile(join(root, "nope.json")))).toBe("KEYSTORE_MISSING");
  });

  it("refuses a group- or world-writable keystore directory, and a missing parent (no recursive create)", () => {
    const d = join(root, "d");
    mkdirSync(d, { mode: 0o777 });
    chmodSync(d, 0o777);
    expect(code(() => writeKeystoreFile(join(d, "keystore.json"), file()))).toBe(
      "KEYSTORE_PERMISSIONS",
    );
    expect(code(() => writeKeystoreFile(join(root, "x", "y", "keystore.json"), file()))).toBe(
      "KEYSTORE_PERMISSIONS",
    );
  });

  it("garbage in the file is KEYSTORE_CORRUPT", () => {
    const path = join(root, "e.json");
    writeFileSync(path, "not json", { mode: 0o600 });
    expect(code(() => readKeystoreFile(path))).toBe("KEYSTORE_CORRUPT");
    writeFileSync(path, '{"v":1}', { mode: 0o600 });
    expect(code(() => readKeystoreFile(path))).toBe("KEYSTORE_CORRUPT");
  });

  it("a symlinked keystore is read through (stat follows), but the link target must itself be private", () => {
    // its own directory, file and link: it must not rely on a keystore another test wrote, nor leave a loosened mode behind
    const own = mkdtempSync(join(root, "link-"));
    const real = join(own, "keystore.json");
    writeKeystoreFile(real, file());
    chmodSync(real, 0o600);
    const link = join(own, "link.json");
    symlinkSync(real, link);
    expect(readKeystoreFile(link, { allowWeakKdf: true }).address).toBe(ADDR);
    chmodSync(real, 0o644);
    expect(code(() => readKeystoreFile(link, { allowWeakKdf: true }))).toBe("KEYSTORE_PERMISSIONS");
  });
});
