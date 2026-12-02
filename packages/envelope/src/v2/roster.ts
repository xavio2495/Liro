// The roster sidecar (SPEC-ENVELOPE-V2 §9): the member list with their cards, readable only by members. Plaintext
// records are sorted by leaf hash; `rosterRoot` is an RFC 6962-shaped tree over per-record hashes; the sealed form is a
// STREAM under a key derived from the roster key RK (never the DEK), so link holders cannot read it.

import { domain } from "../domains.js";
import { merkleRoot } from "./chunkTree.js";
import { R, W } from "./codec.js";
import { equalCt, h, u8, u64 } from "./crypto.js";
import { V2Error } from "./errors.js";
import { compareLeaves } from "./members.js";
import { rosterSchedule } from "./schedule.js";
import { openStream, type SealedStream, sealStream } from "./stream.js";

export interface RosterRecord {
  leafHash: Uint8Array;
  salt: Uint8Array;
  expiresAt: bigint;
  /** Canonical card v2 bytes. */
  cardBytes: Uint8Array;
}

const sorted = (rs: readonly RosterRecord[]) => {
  for (let i = 1; i < rs.length; i++) {
    if (
      compareLeaves((rs[i - 1] as RosterRecord).leafHash, (rs[i] as RosterRecord).leafHash) >= 0
    ) {
      throw new V2Error(
        "NON_CANONICAL",
        "roster records must be sorted by leaf hash, without repeats",
      );
    }
  }
};

export function encodeRoster(records: readonly RosterRecord[]): Uint8Array {
  sorted(records);
  const w = new W().str(domain("TAG_ROSTER")).u32(records.length);
  for (const r of records)
    w.fixed(r.leafHash, 32, "leafHash")
      .fixed(r.salt, 16, "salt")
      .u64(r.expiresAt)
      .bytes(r.cardBytes);
  return w.done();
}

export function decodeRoster(bytes: Uint8Array, maxRecords = 1024): RosterRecord[] {
  const r = new R(bytes);
  if (r.str(64) !== domain("TAG_ROSTER")) throw new V2Error("MALFORMED", "not a roster");
  const n = r.count(maxRecords, "roster records");
  const out: RosterRecord[] = [];
  for (let i = 0; i < n; i++)
    out.push({
      leafHash: r.fixed(32),
      salt: r.fixed(16),
      expiresAt: r.u64(),
      cardBytes: r.bytes(16 * 1024),
    });
  r.end();
  sorted(out);
  return out;
}

const recordHash = (r: RosterRecord) =>
  h("ROSTER_LEAF", r.leafHash, r.salt, u64(r.expiresAt), r.cardBytes);
const node = (l: Uint8Array, r: Uint8Array) => h("ROSTER_NODE", u8(0x01), l, r);

/** The Merkle root the manifest commits to (`rosterRoot`). */
export function rosterRoot(records: readonly RosterRecord[]): Uint8Array {
  if (records.length === 0) throw new RangeError("a roster has at least one record");
  sorted(records);
  return merkleRoot(records.map(recordHash), node);
}

export interface SealedRoster extends SealedStream {
  rosterRoot: Uint8Array;
}

/** Seals the roster under RK: the result's `root` is the sidecar's chunk root, `rosterRoot` the record tree root. */
export async function sealRoster(
  records: readonly RosterRecord[],
  rk: Uint8Array,
  bodyCtx: Uint8Array,
  chunkSize?: number,
): Promise<SealedRoster> {
  const s = rosterSchedule(rk, bodyCtx);
  try {
    const sealed = await sealStream(
      encodeRoster(records),
      { encKey: s.encKey, noncePrefix: s.noncePrefix, bodyCtx },
      chunkSize,
    );
    return { ...sealed, rosterRoot: rosterRoot(records) };
  } finally {
    s.encKey.fill(0);
    s.noncePrefix.fill(0);
  }
}

/** Opens a sealed roster and checks BOTH roots: the chunk root of the ciphertext and the record tree root. */
export async function openRoster(args: {
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  rk: Uint8Array;
  bodyCtx: Uint8Array;
  chunkCount: number;
  chunkRoot: Uint8Array;
  expectedRosterRoot: Uint8Array;
  chunkSize?: number;
}): Promise<RosterRecord[]> {
  const s = rosterSchedule(args.rk, args.bodyCtx);
  try {
    return await openRosterWithKeys({
      keys: s,
      chunks: args.chunks,
      bodyCtx: args.bodyCtx,
      chunkCount: args.chunkCount,
      chunkRoot: args.chunkRoot,
      expectedRosterRoot: args.expectedRosterRoot,
      ...(args.chunkSize !== undefined ? { chunkSize: args.chunkSize } : {}),
    });
  } finally {
    s.encKey.fill(0);
    s.noncePrefix.fill(0);
  }
}

/** `openRoster` for a holder of the roster's key schedule (a page gets it from the local signer, never RK itself). */
export async function openRosterWithKeys(args: {
  keys: { encKey: Uint8Array; noncePrefix: Uint8Array };
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  bodyCtx: Uint8Array;
  chunkCount: number;
  chunkRoot: Uint8Array;
  expectedRosterRoot: Uint8Array;
  chunkSize?: number;
}): Promise<RosterRecord[]> {
  const plain = await openStream(
    args.chunks,
    { encKey: args.keys.encKey, noncePrefix: args.keys.noncePrefix, bodyCtx: args.bodyCtx },
    {
      chunkCount: args.chunkCount,
      expectedRoot: args.chunkRoot,
      ...(args.chunkSize !== undefined ? { chunkSize: args.chunkSize } : {}),
    },
  );
  const total = new Uint8Array(plain.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of plain) {
    total.set(p, o);
    o += p.length;
  }
  const records = decodeRoster(total);
  if (!equalCt(rosterRoot(records), args.expectedRosterRoot))
    throw new V2Error("CHUNK_ROOT_MISMATCH", "the roster records do not match the committed root");
  return records;
}
