import { describe, expect, test } from "vitest";
import {
  decodeEnvelope,
  encodeEnvelope,
  evmToQorAddress,
  isLiroError,
  type Manifest,
  manifestHash,
  memberSetDigest,
} from "../src/index.js";
import { decodeManifest, encodeManifest, manifestSignBytes } from "../src/internals.js";

// Reviewer-written adversarial tests for the canonical encoding.
// Tests marked assert the behaviours product-head accepted after the interface review
// (strict decode, range checks, charset checks) and fail on 5325497.

import { realEntry } from "./fixtures.js";

const fill = (n: number, v: number) => new Uint8Array(n).fill(v);
// Valid canonical addresses, sorted ascending (bytewise) so they are legal member order.
const [A1, A2, A3] = [0x11, 0x22, 0x33]
  .map((b) => evmToQorAddress(`0x${b.toString(16).repeat(20)}`))
  .sort() as [string, string, string];

function sample(): Manifest {
  const members = [
    { address: A1, keyHash: fill(32, 1), entry: realEntry(1) },
    { address: A2, keyHash: fill(32, 2), entry: realEntry(2) },
  ];
  return {
    version: 1,
    chainId: "qorechain-diana",
    appId: "liro",
    purpose: "dataroom/doc",
    docId: fill(32, 7),
    epoch: 3n,
    uploader: A1,
    memberSetDigest: memberSetDigest(members),
    members,
    body: { nonce: fill(12, 5), hash: fill(32, 6), size: 1234, uri: "ipfs://x" },
    keyCommitment: fill(32, 4),
    createdAt: 1_790_000_000n,
  };
}

const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);

function malformed(fn: () => unknown): boolean {
  try {
    fn();
    return false;
  } catch (e) {
    return isLiroError(e, "MALFORMED_MANIFEST");
  }
}

describe("decode is strict", () => {
  test("every strict prefix fails with MALFORMED_MANIFEST (never a raw RangeError)", () => {
    const b = encodeManifest(sample());
    for (let n = 0; n < b.length; n++) {
      expect(
        malformed(() => decodeManifest(b.subarray(0, n))),
        `prefix ${n}`,
      ).toBe(true);
    }
  });

  test("any single bit flip either fails to decode or changes the sign bytes", () => {
    const base = sample();
    const baseSign = manifestSignBytes(base);
    const b = encodeManifest(base);
    for (let i = 0; i < b.length; i++) {
      for (let bit = 0; bit < 8; bit++) {
        const t = b.slice();
        t[i] = (t[i] as number) ^ (1 << bit);
        let decoded: Manifest;
        try {
          decoded = decodeManifest(t);
        } catch (e) {
          // only typed errors allowed
          expect(isLiroError(e), `byte ${i} bit ${bit}: ${String(e)}`).toBe(true);
          continue;
        }
        expect(eq(manifestSignBytes(decoded), baseSign), `byte ${i} bit ${bit} aliased`).toBe(
          false,
        );
      }
    }
  });

  test("a BOM inside a string field is rejected, not silently stripped", () => {
    const m = sample();
    const b = encodeManifest(m);
    // layout: str(domain)=4+16, u8 version, then str(chainId)
    const off = 4 + "liro/v1/manifest".length + 1;
    const len = new DataView(b.buffer, b.byteOffset + off, 4).getUint32(0);
    const out = new Uint8Array(b.length + 3);
    out.set(b.subarray(0, off), 0);
    new DataView(out.buffer).setUint32(off, len + 3);
    out.set([0xef, 0xbb, 0xbf], off + 4);
    out.set(b.subarray(off + 4), off + 7);
    expect(malformed(() => decodeManifest(out))).toBe(true);
  });

  test("invalid UTF-8 and overlong encodings are rejected", () => {
    const m = sample();
    const b = encodeManifest(m);
    const off = 4 + "liro/v1/manifest".length + 1 + 4; // first byte of chainId
    const bad = b.slice();
    bad[off] = 0xc0; // overlong lead byte, never valid
    expect(malformed(() => decodeManifest(bad))).toBe(true);
  });

  test("encoder refuses unsorted or duplicate members (one encoding per manifest)", () => {
    const m = sample();
    const dup = { ...m, members: [m.members[0], m.members[0]] } as Manifest;
    expect(() => encodeManifest(dup)).toThrow();
    const swapped = sample();
    swapped.members = [swapped.members[1], swapped.members[0]] as Manifest["members"];
    expect(() => encodeManifest(swapped)).toThrow();
  });

  test("envelope: trailing bytes after the signature are rejected", () => {
    const e = { manifest: sample(), signature: fill(64, 3) };
    const b = encodeEnvelope(e);
    const t = new Uint8Array(b.length + 1);
    t.set(b);
    expect(malformed(() => decodeEnvelope(t))).toBe(true);
  });

  test("a huge length prefix does not allocate or hang", () => {
    const b = encodeManifest(sample());
    const t = b.slice();
    // first length prefix (domain string) = 0xffffffff
    new DataView(t.buffer).setUint32(0, 0xffffffff);
    expect(malformed(() => decodeManifest(t))).toBe(true);
  });

  test("a huge member count with a tiny body fails fast", () => {
    const m = sample();
    const b = encodeManifest(m);
    // locate u32(n): after str(domain) u8 str(chainId) str(appId) str(purpose) bytes(docId) u64 str(uploader) bytes(setDigest)
    const enc = new TextEncoder();
    const off =
      4 +
      "liro/v1/manifest".length +
      1 +
      (4 + enc.encode(m.chainId).length) +
      (4 + enc.encode(m.appId).length) +
      (4 + enc.encode(m.purpose).length) +
      (4 + 32) +
      8 +
      (4 + enc.encode(m.uploader).length) +
      (4 + 32);
    const t = b.slice();
    new DataView(t.buffer).setUint32(off, 0xffffffff);
    const t0 = Date.now();
    expect(malformed(() => decodeManifest(t))).toBe(true);
    expect(Date.now() - t0).toBeLessThan(1000);
  });
});

describe("encoding is unambiguous", () => {
  test("field boundaries cannot be shifted (chainId/appId split)", () => {
    const a = sample();
    a.chainId = "ab";
    a.appId = "c";
    const b = sample();
    b.chainId = "a";
    b.appId = "bc";
    expect(eq(manifestSignBytes(a), manifestSignBytes(b))).toBe(false);
    expect(eq(manifestHash(a), manifestHash(b))).toBe(false);
  });

  test("sign bytes differ from the plain manifest bytes (domain separation)", () => {
    const m = sample();
    expect(eq(manifestSignBytes(m), encodeManifest(m))).toBe(false);
  });

  test("epoch outside u64 is rejected, not wrapped to a smaller value", () => {
    const m = sample();
    m.epoch = 2n ** 64n;
    expect(() => encodeManifest(m)).toThrow();
    m.epoch = -1n;
    expect(() => encodeManifest(m)).toThrow();
  });

  test("createdAt outside u64 is rejected", () => {
    const m = sample();
    m.createdAt = 2n ** 64n;
    expect(() => encodeManifest(m)).toThrow();
  });

  test("non-integer / negative / unsafe body.size is rejected with a LiroError", () => {
    for (const size of [1.5, -1, Number.NaN, Number.MAX_SAFE_INTEGER + 2]) {
      const m = sample();
      m.body.size = size;
      let err: unknown;
      try {
        encodeManifest(m);
      } catch (e) {
        err = e;
      }
      expect(isLiroError(err), `size ${size}`).toBe(true);
    }
  });

  test("lone surrogates in uri / uploader are rejected (would alias U+FFFD)", () => {
    const a = sample();
    a.body.uri = "\ud800";
    expect(() => encodeManifest(a)).toThrow();
  });

  test("wrong-length fixed fields are rejected at encode time", () => {
    for (const mutate of [
      (m: Manifest) => {
        m.docId = fill(31, 1);
      },
      (m: Manifest) => {
        m.body.nonce = fill(11, 1);
      },
      (m: Manifest) => {
        m.body.hash = fill(33, 1);
      },
      (m: Manifest) => {
        m.keyCommitment = fill(0, 1);
      },
      (m: Manifest) => {
        m.memberSetDigest = fill(31, 1);
      },
    ]) {
      const m = sample();
      mutate(m);
      expect(() => decodeManifest(encodeManifest(m))).toThrow();
    }
  });
});

describe("member set digest", () => {
  const a = { address: A1, keyHash: fill(32, 1) };
  const b = { address: A2, keyHash: fill(32, 2) };

  test("adding, removing or swapping a key changes the digest", () => {
    const base = memberSetDigest([a, b]);
    expect(eq(memberSetDigest([a]), base)).toBe(false);
    expect(eq(memberSetDigest([a, b, { address: A3, keyHash: fill(32, 3) }]), base)).toBe(false);
    // same keys attached to the other addresses
    const swapped = [
      { address: A1, keyHash: fill(32, 2) },
      { address: A2, keyHash: fill(32, 1) },
    ];
    expect(eq(memberSetDigest(swapped), base)).toBe(false);
  });

  test("empty set and single element are distinct and do not throw", () => {
    expect(eq(memberSetDigest([]), memberSetDigest([a]))).toBe(false);
  });

  test("address case variants are not two members", () => {
    expect(() =>
      memberSetDigest([
        { address: A1, keyHash: fill(32, 1) },
        { address: A1.toUpperCase(), keyHash: fill(32, 2) },
      ]),
    ).toThrow();
  });
});
