import { bytesEqual, utf8 } from "./bytes.js";
import {
  existenceRoot,
  IAVL_SPEC,
  nonExistenceRoot,
  ProofError,
  parseCommitmentProof,
  TENDERMINT_SPEC,
  verifyExistence,
  verifyNonExistence,
} from "./ics23.js";

/**
 * What the chain sends for one entry of a module store: an IAVL proof inside the module's tree, then a simple-merkle
 * proof of that tree's root among the module stores, under the app hash.
 */
export interface StoreProof {
  /** the module store name, e.g. "evm" or "pqc" */
  store: string;
  /** the key inside that store */
  key: Uint8Array;
  /** the value the proof must establish, or null to establish that the key is absent */
  value: Uint8Array | null;
  /** the two CommitmentProof messages, store proof first */
  proofs: readonly [Uint8Array, Uint8Array];
}

/**
 * Check a store proof against an app hash that the caller has already authenticated (a verified header). Throws a
 * ProofError when anything differs: key, value, a step of either path, the store name, or the final root.
 */
export function verifyStoreProof(p: StoreProof, appHash: Uint8Array): void {
  const inner = parseCommitmentProof(p.proofs[0]);
  const outer = parseCommitmentProof(p.proofs[1]);
  if (outer.kind !== "exist")
    throw new ProofError("the store-level proof must be a membership proof");

  let storeRoot: Uint8Array;
  if (p.value !== null) {
    if (inner.kind !== "exist")
      throw new ProofError("expected a membership proof for a present value");
    storeRoot = existenceRoot(inner.proof);
    verifyExistence(inner.proof, IAVL_SPEC, storeRoot, p.key, p.value);
  } else {
    if (inner.kind !== "nonexist")
      throw new ProofError("expected an absence proof for an absent value");
    storeRoot = nonExistenceRoot(inner.proof);
    verifyNonExistence(inner.proof, IAVL_SPEC, storeRoot, p.key);
  }
  verifyExistence(outer.proof, TENDERMINT_SPEC, appHash, utf8(p.store), storeRoot);
  // the store root must be what the outer proof carries (verifyExistence compared it as the value)
  if (!bytesEqual(outer.proof.value, storeRoot)) throw new ProofError("store root mismatch");
}
