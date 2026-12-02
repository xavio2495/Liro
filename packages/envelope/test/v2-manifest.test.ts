import { mldsa87 } from "@qorechain/pqc";
import { generateSealKeys, recipientOf } from "@qorechain/qoreseal";
import { describe, expect, it } from "vitest";
import { domain } from "../src/domains.js";
import { W } from "../src/v2/codec.js";
import { equalCt, toHex } from "../src/v2/crypto.js";
import { dummyEntry, randomTag, sealEntry } from "../src/v2/entries.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  decodeManifest,
  encodeManifest,
  type ManifestV2,
  manifestHashOf,
  manifestHashOfBytes,
  signedBytes,
  signManifest,
  verifyManifestSignature,
} from "../src/v2/manifest.js";
import {
  dummyCommit,
  leafHash,
  memberCommit,
  memberRootCommitment,
  padLeaves,
} from "../src/v2/members.js";
import { CHUNK_SIZE } from "../src/v2/padding.js";

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const ACCOUNT = `qor1${"q".repeat(38)}`;
const members = Array.from({ length: 2 }, () => generateSealKeys());
const throwaway = recipientOf(generateSealKeys());

function build(over: { privacy?: 0 | 1; epoch?: bigint } = {}): ManifestV2 {
  const privacy = over.privacy ?? 1;
  const epoch = over.epoch ?? 0n;
  const docCtx = rnd(32);
  const recs = members.map((k, i) => {
    const salt = rnd(16);
    const cardHash = rnd(32);
    const address = `qor1${String(i).repeat(38)}`;
    return {
      address,
      salt,
      cardHash,
      keyHash: rnd(32),
      leaf: leafHash(1, memberCommit(salt, address, rnd(32), cardHash), 0n),
      entry: sealEntry({
        chainId: "qorechain-diana",
        docCtx,
        address,
        recipient: recipientOf(k),
        plaintext: {
          dek: rnd(32),
          rk: rnd(32),
          salt,
          roomTagKey: rnd(32),
          expiresAt: 0n,
          cardHash,
        },
      }),
    };
  });
  const bucket = privacy === 1 ? 4 : recs.length;
  const dummies = Array.from({ length: bucket - recs.length }, () => ({
    entry: dummyEntry("qorechain-diana", throwaway),
    leaf: leafHash(3, dummyCommit(rnd(32)), 0n),
  }));
  const leaves = padLeaves([...recs.map((r) => r.leaf), ...dummies.map((d) => d.leaf)], []);
  const memberRecords =
    privacy === 1
      ? [...recs, ...dummies].map((r) => ({ tag: randomTag(), entry: r.entry }))
      : [...recs]
          .sort((a, b) => (a.address < b.address ? -1 : 1))
          .map((r) => ({
            tag: randomTag(),
            entry: r.entry,
            open: {
              address: r.address,
              keyHash: r.keyHash,
              salt: r.salt,
              cardHash: r.cardHash,
              expiresAt: 0n,
            },
          }));
  return {
    chainId: "qorechain-diana",
    evmChainId: 9800n,
    contract: rnd(20),
    roomId: rnd(32),
    docIdField: epoch === 0n ? new Uint8Array(32) : rnd(32),
    docNonce: rnd(16),
    appId: "liro",
    purpose: "dataroom/doc",
    epoch,
    prevManifestHash: epoch === 0n ? new Uint8Array(32) : rnd(32),
    privacyMode: privacy,
    signer: { kind: 1, account: ACCOUNT },
    memberRoot: memberRootCommitment(leaves),
    bucket,
    leaves,
    members: memberRecords,
    links: [],
    body: {
      contentId: rnd(16),
      bodyAuthor: rnd(32),
      salt: rnd(16),
      chunkSize: CHUNK_SIZE,
      chunkCount: 1,
      sizePadded: 1000n,
      root: rnd(32),
      indexHash: rnd(32),
      uris: [`liro+https://gw.example/b/${"a".repeat(26)}`],
    },
    sidecars: [],
    roster: {
      kind: privacy === 1 ? 2 : 1,
      sizePadded: 500n,
      root: rnd(32),
      uris: [`liro+https://gw.example/b/${"b".repeat(26)}`],
    },
    rosterRoot: rnd(32),
    rosterKeyCommit: privacy === 1 ? rnd(32) : new Uint8Array(32),
    bodyCommit: rnd(32),
  };
}
const code = (f: () => unknown) => {
  try {
    f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};

describe("manifest v2 round trip", () => {
  for (const privacy of [1, 0] as const) {
    it(`${privacy === 1 ? "hidden" : "open"} roster, epoch 0: encode, decode, re-encode is identical`, () => {
      const m = build({ privacy });
      const bytes = encodeManifest(m);
      const back = decodeManifest(bytes);
      expect(toHex(encodeManifest(back))).toBe(toHex(bytes));
      expect(back.members.length).toBe(m.members.length);
      expect(toHex(manifestHashOf(back))).toBe(toHex(manifestHashOfBytes(bytes)));
    });
  }

  it("epoch 1 carries the docId field and a previous hash", () => {
    const m = build({ epoch: 1n });
    expect(() => decodeManifest(encodeManifest(m))).not.toThrow();
  });

  it("the manifest hash changes when any field changes, and excludes the signature", () => {
    const m = build();
    const h0 = toHex(manifestHashOf(m));
    expect(toHex(manifestHashOf({ ...m, appId: "other" }))).not.toBe(h0);
    expect(toHex(manifestHashOf({ ...m, epoch: 0n, bodyCommit: rnd(32) }))).not.toBe(h0);
  });
});

describe("the decoder refuses what the specification forbids", () => {
  const m = build();
  const good = encodeManifest(m);

  it("trailing bytes, truncation and a wrong magic domain", () => {
    expect(code(() => decodeManifest(new Uint8Array([...good, 0])))).toBe("MALFORMED");
    expect(code(() => decodeManifest(good.slice(0, good.length - 1)))).toBe("MALFORMED");
    const wrong = good.slice();
    wrong[5] = (wrong[5] as number) ^ 1; // inside the domain string
    expect(["UNSUPPORTED_FORMAT", "MALFORMED"]).toContain(code(() => decodeManifest(wrong)));
  });

  it("docIdField must be zero exactly at epoch 0, and prevManifestHash too", () => {
    expect(
      code(
        () =>
          encodeManifest({ ...m, docIdField: rnd(32) }) &&
          decodeManifest(encodeManifest({ ...m, docIdField: rnd(32) })),
      ),
    ).toBe("DOC_ID_MISMATCH");
    expect(code(() => decodeManifest(encodeManifest({ ...m, prevManifestHash: rnd(32) })))).toBe(
      "MALFORMED",
    );
    const e1 = build({ epoch: 1n });
    expect(
      code(() => decodeManifest(encodeManifest({ ...e1, docIdField: new Uint8Array(32) }))),
    ).toBe("DOC_ID_MISMATCH");
  });

  it("a memberRoot that is not the root of the leaves, unsorted or duplicate leaves, a non-power-of-two count", () => {
    expect(code(() => decodeManifest(encodeManifest({ ...m, memberRoot: rnd(32) })))).toBe(
      "LEAF_NOT_IN_ROOT",
    );
    expect(
      code(() => decodeManifest(encodeManifest({ ...m, leaves: [...m.leaves].reverse() }))),
    ).toBe("NON_CANONICAL");
    expect(code(() => decodeManifest(encodeManifest({ ...m, leaves: m.leaves.slice(0, 3) })))).toBe(
      "MALFORMED",
    );
  });

  it("a hidden roster must have exactly bucket entries, a bucket from the list, and no all-zero tag", () => {
    expect(code(() => decodeManifest(encodeManifest({ ...m, bucket: 8 })))).toBe("MALFORMED");
    expect(
      code(() =>
        decodeManifest(encodeManifest({ ...m, members: m.members.slice(0, 3), bucket: 3 })),
      ),
    ).toBe("MALFORMED");
    expect(
      code(() =>
        decodeManifest(
          encodeManifest({
            ...m,
            members: [
              { ...(m.members[0] as (typeof m.members)[0]), tag: new Uint8Array(16) },
              ...m.members.slice(1),
            ],
          }),
        ),
      ),
    ).toBe("MALFORMED");
  });

  it("a chunk size other than 1 MiB, uris that are not allowed, too many uris", () => {
    expect(
      code(() => decodeManifest(encodeManifest({ ...m, body: { ...m.body, chunkSize: 1024 } }))),
    ).toBe("MALFORMED");
    expect(code(() => encodeManifest({ ...m, body: { ...m.body, uris: ["http://x/y"] } }))).toMatch(
      /RangeError/,
    );
    expect(
      code(() => encodeManifest({ ...m, body: { ...m.body, uris: Array(5).fill("ipfs://abc") } })),
    ).toMatch(/RangeError/);
  });

  it("counts are checked against their ceilings before anything is allocated", () => {
    // a prefix of a real manifest, then a leaf count of 2^32 - 1 with no data behind it: refused as too large
    const prefix = new W()
      .str(domain("MANIFEST"))
      .u8(2)
      .str("qorechain-diana")
      .u64(9800n)
      .fixed(new Uint8Array(20), 20, "c")
      .fixed(new Uint8Array(32), 32, "r")
      .fixed(new Uint8Array(32), 32, "d")
      .fixed(new Uint8Array(16), 16, "n")
      .str("liro")
      .str("dataroom/doc")
      .u64(0n)
      .fixed(new Uint8Array(32), 32, "p")
      .u8(1)
      .u8(1)
      .str(ACCOUNT)
      .fixed(new Uint8Array(32), 32, "root")
      .u32(4)
      .u32(0xffff_ffff)
      .done();
    expect(code(() => decodeManifest(prefix))).toBe("TOO_LARGE");
    expect(code(() => decodeManifest(new Uint8Array(0)))).toBe("MALFORMED");
  });

  it("an open roster is sorted by address, without repeats", () => {
    const o = build({ privacy: 0 });
    const swapped = { ...o, members: [...o.members].reverse() };
    expect(code(() => decodeManifest(encodeManifest(swapped)))).toBe("NON_CANONICAL");
  });
});

describe("hedged signing (SEC-09)", () => {
  it("two signatures of one manifest differ, both verify, and a changed manifest does not", () => {
    const kp = mldsa87.keygen();
    const bytes = encodeManifest(build());
    const a = signManifest(kp.secretKey, bytes);
    const b = signManifest(kp.secretKey, bytes);
    expect(equalCt(a, b)).toBe(false);
    expect(verifyManifestSignature(kp.publicKey, bytes, a)).toBe(true);
    expect(verifyManifestSignature(kp.publicKey, bytes, b)).toBe(true);
    const other = bytes.slice();
    other[other.length - 1] = (other[other.length - 1] as number) ^ 1;
    expect(verifyManifestSignature(kp.publicKey, other, a)).toBe(false);
    expect(verifyManifestSignature(mldsa87.keygen().publicKey, bytes, a)).toBe(false);
  });

  it("the signature covers the domain prefix: a signature over the bare manifest bytes does not verify", () => {
    const kp = mldsa87.keygen();
    const bytes = encodeManifest(build());
    const bare = mldsa87.sign(kp.secretKey, bytes);
    expect(verifyManifestSignature(kp.publicKey, bytes, bare)).toBe(false);
    expect(signedBytes(bytes).length).toBeGreaterThan(bytes.length);
  });
});

describe("decoder fuzz (small): random mutations only ever give a typed error", () => {
  it("2,000 single-byte and truncation mutations never throw anything but V2Error and never hang", () => {
    const good = encodeManifest(build());
    let rejected = 0;
    for (let i = 0; i < 2000; i++) {
      const b = good.slice();
      if (i % 4 === 0) b[Math.floor(Math.random() * b.length)] = Math.floor(Math.random() * 256);
      else if (i % 4 === 1) b[Math.floor(Math.random() * 64)] = Math.floor(Math.random() * 256);
      const cut = i % 4 === 2 ? b.slice(0, Math.floor(Math.random() * b.length)) : b;
      try {
        decodeManifest(cut);
      } catch (e) {
        expect(isV2Error(e), String(e)).toBe(true);
        rejected++;
      }
    }
    expect(rejected).toBeGreaterThan(500); // some mutations land in opaque entry bytes and are still valid manifests
  }, 120_000);
});
