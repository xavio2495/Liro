/**
 * A CometBFT 0.38 commit verifier written against the protocol, with Ed25519 from @noble/curves and hashes from
 * @noble/hashes: the header hash (a merkle root over the protobuf encodings of the header's fields), the validator-set
 * hash, the canonical vote bytes a validator signs, and the signature check. It is the alternative to depending on a
 * third-party light-client library; the tests cross-check it against real diana commits (the header hash must equal
 * the block id the validators signed, the set hash must equal the header's, and every signature must verify).
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, fromHex } from "./bytes.js";
import type {
  CommitFacts,
  CommitVerifier,
  RpcBlockId,
  RpcHeader,
  SignedHeader,
  ValidatorSet,
} from "./commit.js";
import { varintBytes } from "./protobuf.js";

// ---------------------------------------------------------------- protobuf encoding of the few messages involved

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

function varintBig(v: bigint): Uint8Array {
  if (v < 0n) v += 1n << 64n; // int64 two's complement as a 10-byte varint
  const out: number[] = [];
  let x = v;
  while (x >= 0x80n) {
    out.push(Number(x & 0x7fn) | 0x80);
    x >>= 7n;
  }
  out.push(Number(x));
  return Uint8Array.from(out);
}

const tag = (num: number, wire: number): Uint8Array => varintBytes((num << 3) | wire);

/** A varint field; proto3 omits it when zero. */
function fVarint(num: number, v: bigint): Uint8Array {
  return v === 0n ? new Uint8Array(0) : concatBytes(tag(num, 0), varintBig(v));
}

/** A length-delimited field; proto3 omits an empty one. */
function fBytes(num: number, b: Uint8Array): Uint8Array {
  return b.length === 0 ? new Uint8Array(0) : concatBytes(tag(num, 2), varintBytes(b.length), b);
}

/** A length-delimited field that is always written, even when empty (a non-nullable embedded message). */
function fMessage(num: number, b: Uint8Array): Uint8Array {
  return concatBytes(tag(num, 2), varintBytes(b.length), b);
}

function fSfixed64(num: number, v: bigint): Uint8Array {
  if (v === 0n) return new Uint8Array(0);
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigInt64(0, v, true);
  return concatBytes(tag(num, 1), out);
}

/** "2026-12-02T16:53:08.675932877Z" as protobuf Timestamp bytes (seconds, nanos). */
export function timestampBytes(rfc3339: string): Uint8Array {
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(rfc3339);
  if (!m) throw new Error(`not an RFC 3339 UTC time: ${rfc3339}`);
  const seconds = BigInt(Math.floor(Date.parse(`${m[1]}Z`) / 1000));
  const nanos = BigInt((m[2] ?? "").padEnd(9, "0") || "0");
  return concatBytes(fVarint(1, seconds), fVarint(2, nanos));
}

/** The time of an RFC 3339 string, in milliseconds since the epoch. */
export function timeMs(rfc3339: string): number {
  return Date.parse(rfc3339.replace(/\.(\d{3})\d*Z$/, ".$1Z"));
}

// ---------------------------------------------------------------- merkle (the simple tree of CometBFT)

function leafHash(b: Uint8Array): Uint8Array {
  return sha256(concatBytes(Uint8Array.of(0), b));
}

function innerHash(l: Uint8Array, r: Uint8Array): Uint8Array {
  return sha256(concatBytes(Uint8Array.of(1), l, r));
}

/** The largest power of two below n (n >= 2). */
function splitPoint(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

export function merkleRoot(items: Uint8Array[]): Uint8Array {
  if (items.length === 0) return sha256(new Uint8Array(0));
  if (items.length === 1) return leafHash(items[0] as Uint8Array);
  const k = splitPoint(items.length);
  return innerHash(merkleRoot(items.slice(0, k)), merkleRoot(items.slice(k)));
}

/**
 * The part of a transaction result that a header commits to (`last_results_hash` of the next block): code (field 1), data (2), gas
 * wanted (5) and gas used (6). Events, log, info and codespace are NOT committed.
 */
export function deterministicResultBytes(r: {
  code: number;
  data: Uint8Array;
  gasWanted: bigint;
  gasUsed: bigint;
}): Uint8Array {
  return concatBytes(
    fVarint(1, BigInt(r.code)),
    fBytes(2, r.data),
    fVarint(5, r.gasWanted),
    fVarint(6, r.gasUsed),
  );
}

// ---------------------------------------------------------------- header and validator set hashes

function blockIdBytes(id: RpcBlockId): Uint8Array {
  const parts = concatBytes(fVarint(1, BigInt(id.parts.total)), fBytes(2, fromHex(id.parts.hash)));
  return concatBytes(fBytes(1, fromHex(id.hash)), fMessage(2, parts));
}

/** The hash of a block header: what the validators sign as the block id. */
export function headerHash(h: RpcHeader): Uint8Array {
  const hex = (s: string): Uint8Array => fBytes(1, s === "" ? new Uint8Array(0) : fromHex(s));
  const version = concatBytes(
    fVarint(1, BigInt(h.version.block)),
    fVarint(2, BigInt(h.version.app ?? "0")),
  );
  const items = [
    version,
    fBytes(1, utf8(h.chain_id)),
    fVarint(1, BigInt(h.height)),
    timestampBytes(h.time),
    blockIdBytes(h.last_block_id),
    hex(h.last_commit_hash),
    hex(h.data_hash),
    hex(h.validators_hash),
    hex(h.next_validators_hash),
    hex(h.consensus_hash),
    hex(h.app_hash),
    hex(h.last_results_hash),
    hex(h.evidence_hash),
    hex(h.proposer_address),
  ];
  return merkleRoot(items);
}

function b64(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

/** The hash of a validator set: a merkle root over (public key, voting power) of each validator, in set order. */
export function validatorSetHash(set: ValidatorSet): Uint8Array {
  return merkleRoot(
    set.validators.map((v) => {
      if (v.pub_key.type !== "tendermint/PubKeyEd25519")
        throw new Error(`unsupported key type ${v.pub_key.type}`);
      const pub = fMessage(1, fBytes(1, b64(v.pub_key.value)));
      return concatBytes(pub, fVarint(2, BigInt(v.voting_power)));
    }),
  );
}

/** The address of an Ed25519 validator key: the first 20 bytes of its SHA-256, as upper-case hex. */
export function addressOf(pubKey: Uint8Array): string {
  return bytesToHex(sha256(pubKey).subarray(0, 20)).toUpperCase();
}

// ---------------------------------------------------------------- what a validator signs

/** The canonical vote a validator signs for a precommit: length-delimited CanonicalVote. */
export function precommitSignBytes(args: {
  chainId: string;
  height: bigint;
  round: bigint;
  blockId: RpcBlockId | null; // null for a nil vote
  timestamp: string;
}): Uint8Array {
  const body = concatBytes(
    fVarint(1, 2n), // SIGNED_MSG_TYPE_PRECOMMIT
    fSfixed64(2, args.height),
    fSfixed64(3, args.round),
    args.blockId
      ? fMessage(
          4,
          concatBytes(
            fBytes(1, fromHex(args.blockId.hash)),
            fMessage(
              2,
              concatBytes(
                fVarint(1, BigInt(args.blockId.parts.total)),
                fBytes(2, fromHex(args.blockId.parts.hash)),
              ),
            ),
          ),
        )
      : new Uint8Array(0),
    fMessage(5, timestampBytes(args.timestamp)),
    fBytes(6, utf8(args.chainId)),
  );
  return concatBytes(varintBytes(body.length), body);
}

// ---------------------------------------------------------------- the verifier

const FLAG_COMMIT = 2;

/** A CommitVerifier built on the functions above. */
export const nativeCommitVerifier: CommitVerifier = {
  headerHash,
  validatorSetHash,
  async inspect(signed: SignedHeader, set: ValidatorSet, chainId: string): Promise<CommitFacts> {
    const { commit } = signed;
    const byAddress = new Map<string, { pub: Uint8Array; power: bigint }>();
    let totalPower = 0n;
    for (const v of set.validators) {
      if (v.pub_key.type !== "tendermint/PubKeyEd25519")
        throw new Error(`unsupported key type ${v.pub_key.type}`);
      const pub = b64(v.pub_key.value);
      const power = BigInt(v.voting_power);
      if (power <= 0n) throw new Error("a validator with no voting power");
      const address = addressOf(pub);
      if (address !== v.address.toUpperCase())
        throw new Error("a validator address does not match its key");
      if (byAddress.has(address)) throw new Error("a validator twice in the set");
      byAddress.set(address, { pub, power });
      totalPower += power;
    }

    let signedPower = 0n;
    let invalidSignatures = 0;
    let unknownValidators = 0;
    const counted = new Set<string>();
    for (const s of commit.signatures) {
      if (s.block_id_flag !== FLAG_COMMIT) continue; // absent and nil votes are not for this block
      const address = s.validator_address.toUpperCase();
      const v = byAddress.get(address);
      if (!v) {
        ++unknownValidators;
        continue;
      }
      if (counted.has(address)) {
        ++invalidSignatures; // a second vote from the same validator never adds power
        continue;
      }
      let ok = false;
      if (s.signature) {
        const msg = precommitSignBytes({
          chainId,
          height: BigInt(commit.height),
          round: BigInt(commit.round),
          blockId: commit.block_id,
          timestamp: s.timestamp,
        });
        try {
          ok = ed25519.verify(b64(s.signature), msg, v.pub);
        } catch {
          ok = false;
        }
      }
      if (ok) {
        counted.add(address);
        signedPower += v.power;
      } else {
        ++invalidSignatures;
      }
    }

    return {
      commitBlockHash: fromHex(commit.block_id.hash),
      commitHeight: Number(commit.height),
      signedPower,
      totalPower,
      invalidSignatures,
      unknownValidators,
    };
  },
};
