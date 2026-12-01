import { describe, expect, test } from "vitest";
import {
  decodeEnvelope,
  decodeManifest,
  encodeEnvelope,
  encodeManifest,
  isLiroError,
  type Manifest,
  manifestHash,
  manifestSignBytes,
  memberSetDigest,
  wrapPurpose,
} from "../src/index.js";

const fill = (n: number, v: number) => new Uint8Array(n).fill(v);

function sample(): Manifest {
  const members = [
    { address: "qor1alice", keyHash: fill(32, 1), entry: fill(40, 9) },
    { address: "qor1bob", keyHash: fill(32, 2), entry: fill(40, 8) },
  ];
  return {
    version: 1,
    chainId: "qorechain-diana",
    appId: "liro",
    purpose: "dataroom/doc",
    docId: fill(32, 7),
    epoch: 3n,
    uploader: "qor1alice",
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
        m.uploader = "qor1bob";
      },
      (m) => {
        m.body.uri = "ipfs://y";
      },
      (m) => {
        m.keyCommitment = fill(32, 0);
      },
      (m) => {
        (m.members[0] as Manifest["members"][number]).entry = fill(40, 0);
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
    const a = { address: "qor1a", keyHash: fill(32, 1) };
    const b = { address: "qor1b", keyHash: fill(32, 2) };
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
});
