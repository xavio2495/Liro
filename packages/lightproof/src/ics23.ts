/**
 * ICS23 membership and non-membership proofs, for the two proof specs QoreChain's stores use: an IAVL tree per module
 * store, and the simple merkle tree that joins the module stores into the app hash. Only SHA-256 and NO_HASH, and only
 * the length prefixes those specs use, are supported; anything else in a proof is refused rather than guessed.
 * Hashing is @noble/hashes; this file is protocol logic (the ICS23 verification rules), not a hash function.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesEqual, compareBytes, concatBytes, startsWith } from "./bytes.js";
import { fields, ProtoError, varintBytes } from "./protobuf.js";

export class ProofError extends Error {
  constructor(message: string) {
    super(`proof: ${message}`);
    this.name = "ProofError";
  }
}

// ---------------------------------------------------------------- the proof messages

/** HashOp: 0 NO_HASH, 1 SHA256. LengthOp: 0 NO_PREFIX, 1 VAR_PROTO. The rest are refused. */
export interface LeafOp {
  hash: number;
  prehashKey: number;
  prehashValue: number;
  length: number;
  prefix: Uint8Array;
}
export interface InnerOp {
  hash: number;
  prefix: Uint8Array;
  suffix: Uint8Array;
}
export interface ExistenceProof {
  key: Uint8Array;
  value: Uint8Array;
  leaf: LeafOp;
  path: InnerOp[];
}
export interface NonExistenceProof {
  key: Uint8Array;
  left?: ExistenceProof;
  right?: ExistenceProof;
}
export type CommitmentProof =
  | { kind: "exist"; proof: ExistenceProof }
  | { kind: "nonexist"; proof: NonExistenceProof };

const EMPTY: Uint8Array = new Uint8Array(0);

function smallInt(v: bigint, what: string): number {
  if (v > 0xffffn) throw new ProofError(`${what} out of range`);
  return Number(v);
}

function parseLeafOp(buf: Uint8Array): LeafOp {
  const op: LeafOp = { hash: 0, prehashKey: 0, prehashValue: 0, length: 0, prefix: EMPTY };
  for (const f of fields(buf)) {
    if (f.wire === 0) {
      if (f.num === 1) op.hash = smallInt(f.value, "leaf hash");
      else if (f.num === 2) op.prehashKey = smallInt(f.value, "leaf prehash_key");
      else if (f.num === 3) op.prehashValue = smallInt(f.value, "leaf prehash_value");
      else if (f.num === 4) op.length = smallInt(f.value, "leaf length");
    } else if (f.num === 5) op.prefix = f.value;
  }
  return op;
}

function parseInnerOp(buf: Uint8Array): InnerOp {
  const op: InnerOp = { hash: 0, prefix: EMPTY, suffix: EMPTY };
  for (const f of fields(buf)) {
    if (f.wire === 0) {
      if (f.num === 1) op.hash = smallInt(f.value, "inner hash");
    } else if (f.num === 2) op.prefix = f.value;
    else if (f.num === 3) op.suffix = f.value;
  }
  return op;
}

function parseExistence(buf: Uint8Array): ExistenceProof {
  let key = EMPTY;
  let value = EMPTY;
  let leaf: LeafOp | undefined;
  const path: InnerOp[] = [];
  for (const f of fields(buf)) {
    if (f.wire !== 2) continue;
    if (f.num === 1) key = f.value;
    else if (f.num === 2) value = f.value;
    else if (f.num === 3) leaf = parseLeafOp(f.value);
    else if (f.num === 4) path.push(parseInnerOp(f.value));
  }
  if (!leaf) throw new ProofError("existence proof without a leaf");
  return { key, value, leaf, path };
}

function parseNonExistence(buf: Uint8Array): NonExistenceProof {
  let key = EMPTY;
  let left: ExistenceProof | undefined;
  let right: ExistenceProof | undefined;
  for (const f of fields(buf)) {
    if (f.wire !== 2) continue;
    if (f.num === 1) key = f.value;
    else if (f.num === 2) left = parseExistence(f.value);
    else if (f.num === 3) right = parseExistence(f.value);
  }
  return { key, ...(left ? { left } : {}), ...(right ? { right } : {}) };
}

/** Parse a CommitmentProof. Batched and compressed proofs are refused: the chain does not send them. */
export function parseCommitmentProof(buf: Uint8Array): CommitmentProof {
  let found: CommitmentProof | undefined;
  try {
    for (const f of fields(buf)) {
      if (f.wire !== 2) throw new ProofError("unexpected field in a commitment proof");
      if (f.num === 1 || f.num === 2) {
        if (found) throw new ProofError("a commitment proof holds one proof");
        found =
          f.num === 1
            ? { kind: "exist", proof: parseExistence(f.value) }
            : { kind: "nonexist", proof: parseNonExistence(f.value) };
      } else throw new ProofError("batched and compressed proofs are not supported");
    }
  } catch (e) {
    if (e instanceof ProtoError) throw new ProofError(e.message);
    throw e;
  }
  if (!found) throw new ProofError("empty commitment proof");
  return found;
}

// ---------------------------------------------------------------- the specs

export interface ProofSpec {
  leaf: {
    hash: number;
    prehashKey: number;
    prehashValue: number;
    length: number;
    prefix: Uint8Array;
  };
  inner: {
    childOrder: number[];
    childSize: number;
    minPrefixLength: number;
    maxPrefixLength: number;
    emptyChild: Uint8Array;
    hash: number;
  };
  minDepth: number;
  maxDepth: number;
}

/** The IAVL spec of cosmos/ics23: the tree inside each module store. */
export const IAVL_SPEC: ProofSpec = {
  leaf: { hash: 1, prehashKey: 0, prehashValue: 1, length: 1, prefix: Uint8Array.of(0) },
  inner: {
    childOrder: [0, 1],
    childSize: 33,
    minPrefixLength: 4,
    maxPrefixLength: 12,
    emptyChild: EMPTY,
    hash: 1,
  },
  minDepth: 0,
  maxDepth: 0,
};

/** The Tendermint (simple merkle) spec of cosmos/ics23: the tree of module stores under the app hash. */
export const TENDERMINT_SPEC: ProofSpec = {
  leaf: { hash: 1, prehashKey: 0, prehashValue: 1, length: 1, prefix: Uint8Array.of(0) },
  inner: {
    childOrder: [0, 1],
    childSize: 32,
    minPrefixLength: 1,
    maxPrefixLength: 1,
    emptyChild: EMPTY,
    hash: 1,
  },
  minDepth: 0,
  maxDepth: 0,
};

// ---------------------------------------------------------------- computing a root

function hashWith(op: number, data: Uint8Array, what: string): Uint8Array {
  if (op === 1) return sha256(data);
  throw new ProofError(`${what}: unsupported hash op ${op}`);
}

function hashOrNone(op: number, data: Uint8Array, what: string): Uint8Array {
  return op === 0 ? data : hashWith(op, data, what);
}

function withLength(op: number, data: Uint8Array): Uint8Array {
  if (op === 0) return data;
  if (op === 1) return concatBytes(varintBytes(data.length), data);
  throw new ProofError(`unsupported length op ${op}`);
}

function applyLeaf(op: LeafOp, key: Uint8Array, value: Uint8Array): Uint8Array {
  if (key.length === 0) throw new ProofError("leaf without a key");
  if (value.length === 0) throw new ProofError("leaf without a value");
  const k = withLength(op.length, hashOrNone(op.prehashKey, key, "prehash key"));
  const v = withLength(op.length, hashOrNone(op.prehashValue, value, "prehash value"));
  return hashWith(op.hash, concatBytes(op.prefix, k, v), "leaf");
}

function applyInner(op: InnerOp, child: Uint8Array): Uint8Array {
  if (child.length === 0) throw new ProofError("inner node without a child");
  return hashWith(op.hash, concatBytes(op.prefix, child, op.suffix), "inner");
}

/** The root an existence proof leads to, without trusting it: call `checkExistence` to compare. */
export function existenceRoot(p: ExistenceProof): Uint8Array {
  let h = applyLeaf(p.leaf, p.key, p.value);
  for (const step of p.path) h = applyInner(step, h);
  return h;
}

// ---------------------------------------------------------------- the rules

function checkAgainstSpec(p: ExistenceProof, spec: ProofSpec): void {
  const l = p.leaf;
  if (
    l.hash !== spec.leaf.hash ||
    l.prehashKey !== spec.leaf.prehashKey ||
    l.prehashValue !== spec.leaf.prehashValue ||
    l.length !== spec.leaf.length
  ) {
    throw new ProofError("leaf operation differs from the spec");
  }
  if (!startsWith(l.prefix, spec.leaf.prefix))
    throw new ProofError("leaf prefix differs from the spec");
  if (spec.minDepth > 0 && p.path.length < spec.minDepth) throw new ProofError("path too short");
  if (spec.maxDepth > 0 && p.path.length > spec.maxDepth) throw new ProofError("path too long");
  const inner = spec.inner;
  const maxLeftChildBytes = (inner.childOrder.length - 1) * inner.childSize;
  for (const step of p.path) {
    if (step.hash !== inner.hash) throw new ProofError("inner hash op differs from the spec");
    // an inner node must never be readable as a leaf
    if (startsWith(step.prefix, spec.leaf.prefix))
      throw new ProofError("inner node carries the leaf prefix");
    if (step.prefix.length < inner.minPrefixLength) throw new ProofError("inner prefix too short");
    if (step.prefix.length > inner.maxPrefixLength + maxLeftChildBytes) {
      throw new ProofError("inner prefix too long");
    }
    if (step.suffix.length % inner.childSize !== 0)
      throw new ProofError("inner suffix has the wrong size");
  }
}

/** Verify that `key` holds `value` under `root`. Returns nothing; throws a ProofError otherwise. */
export function verifyExistence(
  p: ExistenceProof,
  spec: ProofSpec,
  root: Uint8Array,
  key: Uint8Array,
  value: Uint8Array,
): void {
  checkAgainstSpec(p, spec);
  if (!bytesEqual(p.key, key)) throw new ProofError("proof is for another key");
  if (!bytesEqual(p.value, value)) throw new ProofError("proof is for another value");
  if (!bytesEqual(existenceRoot(p), root)) throw new ProofError("proof does not lead to the root");
}

// ---------------------------------------------------------------- non-existence (neighbours)

interface Padding {
  minPrefix: number;
  maxPrefix: number;
  suffix: number;
}

function position(order: number[], branch: number): number {
  const i = order.indexOf(branch);
  if (i < 0) throw new ProofError("branch not in the child order");
  return i;
}

function paddingFor(spec: ProofSpec, branch: number): Padding {
  const idx = position(spec.inner.childOrder, branch);
  const before = idx * spec.inner.childSize;
  return {
    minPrefix: before + spec.inner.minPrefixLength,
    maxPrefix: before + spec.inner.maxPrefixLength,
    suffix: (spec.inner.childOrder.length - 1 - idx) * spec.inner.childSize,
  };
}

function hasPadding(op: InnerOp, pad: Padding): boolean {
  return (
    op.prefix.length >= pad.minPrefix &&
    op.prefix.length <= pad.maxPrefix &&
    op.suffix.length === pad.suffix
  );
}

function orderFromPadding(spec: ProofSpec, op: InnerOp): number {
  const n = spec.inner.childOrder.length;
  for (let branch = 0; branch < n; ++branch) {
    if (hasPadding(op, paddingFor(spec, branch))) return branch;
  }
  throw new ProofError("inner node fits no branch of the spec");
}

function leftBranchesEmpty(spec: ProofSpec, op: InnerOp): boolean {
  const idx = orderFromPadding(spec, op);
  if (idx === 0) return true;
  const size = spec.inner.childSize;
  const start = op.prefix.length - idx * size;
  if (start < 0) return false;
  for (let i = 0; i < idx; ++i) {
    const chunk = op.prefix.subarray(start + i * size, start + (i + 1) * size);
    if (!bytesEqual(chunk, spec.inner.emptyChild)) return false;
  }
  return true;
}

function rightBranchesEmpty(spec: ProofSpec, op: InnerOp): boolean {
  const idx = orderFromPadding(spec, op);
  const right = spec.inner.childOrder.length - 1 - idx;
  if (right === 0) return true;
  const size = spec.inner.childSize;
  if (op.suffix.length !== right * size) return false;
  for (let i = 0; i < right; ++i) {
    if (!bytesEqual(op.suffix.subarray(i * size, (i + 1) * size), spec.inner.emptyChild))
      return false;
  }
  return true;
}

function isLeftMost(spec: ProofSpec, path: InnerOp[]): boolean {
  const pad = paddingFor(spec, spec.inner.childOrder[0] as number);
  return path.every((step) => hasPadding(step, pad) || leftBranchesEmpty(spec, step));
}

function isRightMost(spec: ProofSpec, path: InnerOp[]): boolean {
  const last = spec.inner.childOrder[spec.inner.childOrder.length - 1] as number;
  const pad = paddingFor(spec, last);
  return path.every((step) => hasPadding(step, pad) || rightBranchesEmpty(spec, step));
}

function isLeftNeighbor(spec: ProofSpec, left: InnerOp[], right: InnerOp[]): boolean {
  let l = left;
  let r = right;
  while (l.length > 0 && r.length > 0) {
    const topL = l[l.length - 1] as InnerOp;
    const topR = r[r.length - 1] as InnerOp;
    l = l.slice(0, -1);
    r = r.slice(0, -1);
    if (bytesEqual(topL.prefix, topR.prefix) && bytesEqual(topL.suffix, topR.suffix)) continue;
    // the first ancestors that differ must be adjacent branches; below them the left path hugs the right edge
    // and the right path the left edge
    if (orderFromPadding(spec, topR) !== orderFromPadding(spec, topL) + 1) return false;
    return isRightMost(spec, l) && isLeftMost(spec, r);
  }
  return false;
}

/** The root a non-existence proof leads to (from whichever neighbour it carries); both must agree. */
export function nonExistenceRoot(p: NonExistenceProof): Uint8Array {
  const roots = [p.left, p.right]
    .filter((x): x is ExistenceProof => x !== undefined)
    .map(existenceRoot);
  const first = roots[0];
  if (!first) throw new ProofError("non-existence proof without a neighbour");
  if (roots.some((r) => !bytesEqual(r, first)))
    throw new ProofError("neighbours lead to different roots");
  return first;
}

/** Verify that `key` is absent under `root`: its neighbours are present, adjacent, and surround it. */
export function verifyNonExistence(
  p: NonExistenceProof,
  spec: ProofSpec,
  root: Uint8Array,
  key: Uint8Array,
): void {
  if (spec.leaf.prehashKey !== 0)
    throw new ProofError("key order is only checked for unhashed keys");
  if (!bytesEqual(p.key, key)) throw new ProofError("proof is for another key");
  if (p.left) verifyExistence(p.left, spec, root, p.left.key, p.left.value);
  if (p.right) verifyExistence(p.right, spec, root, p.right.key, p.right.value);
  if (p.left && compareBytes(p.left.key, key) >= 0)
    throw new ProofError("left neighbour is not below the key");
  if (p.right && compareBytes(p.right.key, key) <= 0)
    throw new ProofError("right neighbour is not above the key");
  if (!p.left && !p.right) throw new ProofError("non-existence proof without a neighbour");
  let ok: boolean;
  if (!p.left) ok = isLeftMost(spec, (p.right as ExistenceProof).path);
  else if (!p.right) ok = isRightMost(spec, p.left.path);
  else ok = isLeftNeighbor(spec, p.left.path, p.right.path);
  if (!ok) throw new ProofError("neighbours are not adjacent");
}
