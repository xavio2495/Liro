import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { fromHex, toHex } from "../src/v2/crypto.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  dummyCommit,
  leafHash,
  linkCommit,
  memberCommit,
  memberPath,
  memberRoot,
  memberRootCommitment,
  padLeaves,
  verifyMemberPath,
} from "../src/v2/members.js";

interface C {
  id: string;
  inputs: Record<string, any>;
  expected?: Record<string, any>;
}
const cases = (
  JSON.parse(readFileSync(join(import.meta.dirname, "vectors", "v2", "leaves.json"), "utf8")) as {
    cases: C[];
  }
).cases;
const hx = fromHex;

describe("leaves.json (the independent vectors)", () => {
  for (const c of cases) {
    it(c.id, () => {
      const i = c.inputs;
      const e = c.expected as Record<string, any>;
      if (c.id === "member-commit") {
        expect(toHex(memberCommit(hx(i.salt), i.address, hx(i.keyHash), hx(i.cardHash)))).toBe(
          e.commit,
        );
      } else if (c.id === "link-commit")
        expect(toHex(linkCommit(hx(i.linkId), hx(i.fetchToken)))).toBe(e.commit);
      else if (c.id === "dummy-commit") expect(toHex(dummyCommit(hx(i.random)))).toBe(e.commit);
      else if (c.id.startsWith("leaf-")) {
        expect(
          toHex(
            leafHash(
              i.kind,
              hx(i.commit),
              BigInt(i.expiresAt),
              i.account20 ? hx(i.account20) : undefined,
            ),
          ),
        ).toBe(e.leaf);
        if (e.differs !== undefined) expect(e.differs).toBe(true);
      } else {
        const padded = padLeaves(
          (i.realLeaves as string[]).map(hx),
          (i.dummyLeaves as string[]).map(hx),
        );
        expect(padded.map(toHex)).toEqual(e.leaves);
        const root = memberRoot(padded);
        expect(toHex(root)).toBe(e.root);
        expect(toHex(memberRootCommitment(padded))).toBe(e.committedRoot);
        expect(Math.log2(padded.length)).toBe(e.depth);
        for (const [idx, sibs] of Object.entries(e.paths as Record<string, string[]>)) {
          const path = memberPath(padded, Number(idx));
          expect(path.map(toHex)).toEqual(sibs);
          expect(
            verifyMemberPath(
              padded[Number(idx)] as Uint8Array,
              Number(idx),
              path,
              padded.length,
              root,
            ),
          ).toBe(true);
        }
      }
    });
  }
});

describe("the tree refuses what the specification forbids", () => {
  const leaf = (n: number) => leafHash(3, dummyCommit(new Uint8Array(32).fill(n)), 0n);
  const code = (f: () => unknown) => {
    try {
      f();
      return "no error";
    } catch (e) {
      return isV2Error(e) ? e.code : String(e);
    }
  };

  it("duplicate leaves, unsorted leaves and a non-power-of-two count", () => {
    expect(code(() => padLeaves([leaf(1), leaf(1)], []))).toBe("MALFORMED");
    const sorted = padLeaves([leaf(1), leaf(2)], []);
    expect(code(() => memberRoot([...sorted].reverse()))).toBe("NON_CANONICAL");
    expect(
      code(() => memberRoot([leaf(1), leaf(2), leaf(3)].sort((a, b) => Buffer.compare(a, b)))),
    ).toBe("MALFORMED");
  });

  it("not enough dummies to reach a power of two", () => {
    expect(() => padLeaves([leaf(1), leaf(2), leaf(3)], [])).toThrow(/need 1 dummy/);
  });

  it("a path of the wrong depth, the wrong index or for another leaf does not verify; a node cannot pass as a leaf", () => {
    const leaves = padLeaves(
      [leaf(1), leaf(2), leaf(3), leaf(4), leaf(5)],
      [leaf(6), leaf(7), leaf(8)],
    );
    const root = memberRoot(leaves);
    const path = memberPath(leaves, 3);
    expect(verifyMemberPath(leaves[3] as Uint8Array, 3, path, 8, root)).toBe(true);
    expect(verifyMemberPath(leaves[3] as Uint8Array, 3, path.slice(1), 8, root)).toBe(false);
    expect(
      verifyMemberPath(leaves[3] as Uint8Array, 3, [...path, path[0] as Uint8Array], 8, root),
    ).toBe(false);
    expect(verifyMemberPath(leaves[3] as Uint8Array, 2, path, 8, root)).toBe(false);
    expect(verifyMemberPath(leaves[4] as Uint8Array, 3, path, 8, root)).toBe(false);
    // second preimage: present the root's two children as if the parent were a leaf: the 0x00/0x01 prefixes differ
    const left = memberPath(leaves, 0).at(-1) as Uint8Array;
    expect(verifyMemberPath(left, 0, [], 1, root)).toBe(false);
  });

  it("a member's commitment depends on every input: salt, address, key and card", () => {
    const base = [
      new Uint8Array(16).fill(1),
      "qor1a",
      new Uint8Array(32).fill(2),
      new Uint8Array(32).fill(3),
    ] as const;
    const c0 = toHex(memberCommit(...base));
    expect(toHex(memberCommit(new Uint8Array(16).fill(9), base[1], base[2], base[3]))).not.toBe(c0);
    expect(toHex(memberCommit(base[0], "qor1b", base[2], base[3]))).not.toBe(c0);
    expect(toHex(memberCommit(base[0], base[1], new Uint8Array(32).fill(9), base[3]))).not.toBe(c0);
    expect(toHex(memberCommit(base[0], base[1], base[2], new Uint8Array(32).fill(9)))).not.toBe(c0);
  });
});
