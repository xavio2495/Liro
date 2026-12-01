import { describe, expect, test } from "vitest";
import {
  decodeEnvelope,
  docIdFromLabel,
  encodeEnvelope,
  evmToQorAddress,
  isLiroError,
  type Manifest,
  manifestHash,
  memberSetDigest,
} from "../src/index.js";
import {
  decodeManifest,
  encodeManifest,
  manifestSignBytes,
  wrapPurpose,
} from "../src/internals.js";

import { realEntry } from "./fixtures.js";

const fill = (n: number, v: number) => new Uint8Array(n).fill(v);
const ALICE = "qor178nscfyp0cq2ac5x7un4u98xrj4ayp6pt0kw08";
const BOB = evmToQorAddress(`0x${"11".repeat(20)}`);

function sample(): Manifest {
  const members = [
    { address: ALICE, keyHash: fill(32, 1), entry: realEntry(1) },
    { address: BOB, keyHash: fill(32, 2), entry: realEntry(2) },
  ];
  return {
    version: 1,
    chainId: "qorechain-diana",
    appId: "liro",
    purpose: "dataroom/doc",
    docId: fill(32, 7),
    epoch: 3n,
    uploader: ALICE,
    memberSetDigest: memberSetDigest(members),
    members,
    body: { nonce: fill(12, 5), hash: fill(32, 6), size: 1234, uri: "ipfs://x" },
    keyCommitment: fill(32, 4),
    createdAt: 1_790_000_000n,
  };
}

describe("canonical encoding", () => {
  test("manifest round-trips", () => {
    const m = sample();
    expect(decodeManifest(encodeManifest(m))).toEqual(m);
  });

  test("envelope round-trips", () => {
    const e = { manifest: sample(), signature: fill(64, 3) };
    expect(decodeEnvelope(encodeEnvelope(e))).toEqual(e);
  });

  test("trailing bytes are rejected", () => {
    const b = encodeManifest(sample());
    const t = new Uint8Array(b.length + 1);
    t.set(b);
    try {
      decodeManifest(t);
      expect.unreachable();
    } catch (e) {
      expect(isLiroError(e, "MALFORMED_MANIFEST")).toBe(true);
    }
  });

  test("unsorted members cannot be encoded", () => {
    const m = sample();
    m.members.reverse();
    expect(() => encodeManifest(m)).toThrow();
  });

  test("every signed field changes the sign bytes and the manifest hash", () => {
    const base = sample();
    const variants: Array<(m: Manifest) => void> = [
      (m) => {
        m.chainId = "qorechain-vladi";
      },
      (m) => {
        m.appId = "other";
      },
      (m) => {
        m.purpose = "dataroom/other";
      },
      (m) => {
        m.epoch = 4n;
      },
      (m) => {
        m.uploader = BOB;
      },
      (m) => {
        m.body.uri = "ipfs://y";
      },
      (m) => {
        m.keyCommitment = fill(32, 0);
      },
      (m) => {
        (m.members[0] as Manifest["members"][number]).entry = realEntry(3);
      },
    ];
    for (const mutate of variants) {
      const m = sample();
      mutate(m);
      expect(manifestSignBytes(m)).not.toEqual(manifestSignBytes(base));
      expect(manifestHash(m)).not.toEqual(manifestHash(base));
    }
  });

  test("member set digest ignores input order, rejects duplicates, binds keys", () => {
    const a = { address: ALICE, keyHash: fill(32, 1) };
    const b = { address: BOB, keyHash: fill(32, 2) };
    expect(memberSetDigest([a, b])).toEqual(memberSetDigest([b, a]));
    expect(() => memberSetDigest([a, a])).toThrow();
    expect(memberSetDigest([a, b])).not.toEqual(
      memberSetDigest([a, { ...b, keyHash: fill(32, 3) }]),
    );
  });

  test("wrap purpose satisfies QoreSeal's purpose regex (no underscore allowed there)", () => {
    const p = wrapPurpose(fill(32, 0xab));
    expect(p).toMatch(/^[A-Za-z0-9._:/-]{1,128}$/);
    expect(p).toBe(`liro/v1:${"ab".repeat(32)}`);
  });

  test("a BOM-prefixed or otherwise non-canonical string cannot decode (one wire form per manifest)", () => {
    const m = sample();
    const good = encodeManifest(m);
    // replace the u32(4)"liro" appId field with u32(7) EF BB BF "liro"
    const needle = Uint8Array.of(0, 0, 0, 4, 0x6c, 0x69, 0x72, 0x6f);
    let at = -1;
    for (let i = 0; i + needle.length <= good.length && at < 0; i++) {
      if (needle.every((b, j) => good[i + j] === b)) at = i;
    }
    expect(at).toBeGreaterThan(0);
    const bom = Uint8Array.of(0, 0, 0, 7, 0xef, 0xbb, 0xbf, 0x6c, 0x69, 0x72, 0x6f);
    const evil = new Uint8Array(good.length - needle.length + bom.length);
    evil.set(good.subarray(0, at), 0);
    evil.set(bom, at);
    evil.set(good.subarray(at + needle.length), at + bom.length);
    try {
      decodeManifest(evil);
      expect.unreachable();
    } catch (e) {
      expect(isLiroError(e, "MALFORMED_MANIFEST")).toBe(true);
    }
  });

  test("integers never wrap: epoch 2^64 and -1 are rejected, not encoded as 0", () => {
    const hi = sample();
    hi.epoch = 1n << 64n;
    expect(() => encodeManifest(hi)).toThrow(/out of range/);
    const lo = sample();
    lo.epoch = -1n;
    expect(() => encodeManifest(lo)).toThrow(/out of range/);
    const sz = sample();
    sz.body.size = -1;
    expect(() => encodeManifest(sz)).toThrow();
  });

  test("uppercase or malformed addresses and bad uris cannot be encoded", () => {
    const up = sample();
    (up.members[0] as { address: string }).address = ALICE.toUpperCase();
    expect(() => encodeManifest(up)).toThrow();
    const uri = sample();
    uri.body.uri = "ipfs://has space";
    expect(() => encodeManifest(uri)).toThrow();
  });

  test("document labels: letters/digits first, so a flag can never be read as a docId", () => {
    expect(docIdFromLabel("term-sheet.q3_1")).toHaveLength(32);
    expect(docIdFromLabel("a")).toEqual(docIdFromLabel("a"));
    expect(docIdFromLabel("a")).not.toEqual(docIdFromLabel("b"));
    expect(docIdFromLabel("x".repeat(64))).toHaveLength(32);
    for (const bad of [
      "--broadcast",
      "-x",
      ".hidden",
      "_x",
      "",
      "x".repeat(65),
      "Upper",
      "has space",
      "a/b",
    ]) {
      expect(() => docIdFromLabel(bad), bad).toThrow(/label/);
    }
  });
});
