import { describe, expect, it } from "vitest";
import {
  fromHex,
  IAVL_SPEC,
  type NonExistenceProof,
  nonExistenceRoot,
  ProofError,
  parseCommitmentProof,
  verifyNonExistence,
} from "../src/index.js";
import { entry } from "./support.js";

function absence(name: string): NonExistenceProof {
  const p = parseCommitmentProof(fromHex(entry(name).proofs[0]));
  if (p.kind !== "nonexist") throw new Error("not an absence proof");
  return p.proof;
}

describe("an absence proof must show two adjacent neighbours around the key", () => {
  const slotAbsent = absence("LiroRooms slot of an unknown room (absent)");
  const codeAbsent = absence("code hash of an address with no code");
  const key = fromHex(entry("LiroRooms slot of an unknown room (absent)").key);
  const root = nonExistenceRoot(slotAbsent);

  it("the captured proofs verify, under the same store root", () => {
    expect(() => verifyNonExistence(slotAbsent, IAVL_SPEC, root, key)).not.toThrow();
    expect(Buffer.from(nonExistenceRoot(codeAbsent)).toString("hex")).toBe(
      Buffer.from(root).toString("hex"),
    );
    expect(slotAbsent.left ?? slotAbsent.right).toBeDefined();
  });

  it("neighbours that are not adjacent are refused", () => {
    // the left neighbour of one absent key and the right neighbour of another, with a present key between them
    if (!slotAbsent.left || !codeAbsent.right)
      throw new Error("fixture lacks the neighbours this test needs");
    const stretched: NonExistenceProof = { key, left: slotAbsent.left, right: codeAbsent.right };
    expect(() => verifyNonExistence(stretched, IAVL_SPEC, root, key)).toThrow(/adjacent/);
  });

  it("claiming the key sits before the first or after the last entry is refused", () => {
    if (!slotAbsent.left) throw new Error("fixture lacks a left neighbour");
    // only a left neighbour: the key would have to be beyond the last entry of the tree
    expect(() => verifyNonExistence({ key, left: slotAbsent.left }, IAVL_SPEC, root, key)).toThrow(
      ProofError,
    );
    if (slotAbsent.right) {
      // only a right neighbour: the key would have to be before the first entry
      expect(() =>
        verifyNonExistence({ key, right: slotAbsent.right }, IAVL_SPEC, root, key),
      ).toThrow(ProofError);
    }
  });

  it("a key that is itself one of the neighbours is refused", () => {
    const left = slotAbsent.left;
    if (!left) throw new Error("fixture lacks a left neighbour");
    expect(() => verifyNonExistence(slotAbsent, IAVL_SPEC, root, left.key)).toThrow(ProofError);
  });

  it("a proof with no neighbour at all is refused", () => {
    expect(() => verifyNonExistence({ key }, IAVL_SPEC, root, key)).toThrow(ProofError);
  });
});
