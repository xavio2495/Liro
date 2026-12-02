import { sha256 } from "@noble/hashes/sha2.js";
import {
  bytesToHex,
  type CommitFacts,
  type CommitVerifier,
  fromHex,
  type LightBlockSource,
  type RpcHeader,
  type SignedHeader,
  type ValidatorSet,
} from "../src/index.js";

/** A synthetic chain for the trust rules: hashes are plain SHA-256 of JSON, a signature is the string "ok" or "bad". */
export interface FakeVal {
  address: string;
  power: bigint;
}

const enc = (x: unknown): Uint8Array =>
  new TextEncoder().encode(
    JSON.stringify(x, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
  );
const hex = (b: Uint8Array): string => bytesToHex(b).toUpperCase();

export const CHAIN_ID = "fake-1";
export const T0 = Date.parse("2026-12-01T00:00:00Z");

export const fakeVerifier: CommitVerifier = {
  headerHash: (h) => sha256(enc(h)),
  validatorSetHash: (set) => sha256(enc(set.validators.map((v) => [v.address, v.voting_power]))),
  async inspect(signed, set, chainId): Promise<CommitFacts> {
    let total = 0n;
    const power = new Map<string, bigint>();
    for (const v of set.validators) {
      total += BigInt(v.voting_power);
      power.set(v.address, BigInt(v.voting_power));
    }
    let signedPower = 0n;
    let invalid = 0;
    let unknown = 0;
    const seen = new Set<string>();
    for (const s of signed.commit.signatures) {
      if (s.block_id_flag !== 2) continue;
      const p = power.get(s.validator_address);
      if (p === undefined) {
        ++unknown;
        continue;
      }
      if (
        s.signature === `ok:${chainId}:${signed.commit.height}:${signed.commit.block_id.hash}` &&
        !seen.has(s.validator_address)
      ) {
        seen.add(s.validator_address);
        signedPower += p;
      } else ++invalid;
    }
    return {
      commitBlockHash: fromHex(signed.commit.block_id.hash),
      commitHeight: Number(signed.commit.height),
      signedPower,
      totalPower: total,
      invalidSignatures: invalid,
      unknownValidators: unknown,
    };
  },
};

export interface FakeChainSpec {
  /** the validators of height h (the set that signs block h); height `last + 1` is asked for as a next set */
  setFor: (h: number) => FakeVal[];
  from: number;
  last: number;
  /** who signs block h (default: everyone in setFor(h)) */
  signersFor?: (h: number) => string[];
}

export class FakeChain {
  headers = new Map<number, RpcHeader>();
  commits = new Map<number, SignedHeader["commit"]>();
  sets = new Map<number, ValidatorSet>();
  fetches = 0;
  latest: number;

  constructor(private readonly spec: FakeChainSpec) {
    this.latest = spec.last;
    for (let h = spec.from; h <= spec.last + 1; ++h) {
      this.sets.set(h, { validators: spec.setFor(h).map(toRpc) });
    }
    let prev = "";
    for (let h = spec.from; h <= spec.last; ++h) {
      const header: RpcHeader = {
        version: { block: "11", app: "0" },
        chain_id: CHAIN_ID,
        height: String(h),
        time: new Date(T0 + h * 1000).toISOString().replace(".000Z", "Z"),
        last_block_id: { hash: prev, parts: { total: 1, hash: "AA".repeat(32) } },
        last_commit_hash: "",
        data_hash: "",
        validators_hash: hex(fakeVerifier.validatorSetHash(this.sets.get(h) as ValidatorSet)),
        next_validators_hash: hex(
          fakeVerifier.validatorSetHash(this.sets.get(h + 1) as ValidatorSet),
        ),
        consensus_hash: "",
        app_hash: hex(sha256(enc(`app ${h}`))),
        last_results_hash: "",
        evidence_hash: "",
        proposer_address: "",
      };
      this.headers.set(h, header);
      const blockHash = hex(fakeVerifier.headerHash(header));
      prev = blockHash;
      const signers = spec.signersFor ? spec.signersFor(h) : spec.setFor(h).map((v) => v.address);
      this.commits.set(h, {
        height: String(h),
        round: 0,
        block_id: { hash: blockHash, parts: { total: 1, hash: "AA".repeat(32) } },
        signatures: signers.map((a) => ({
          block_id_flag: 2,
          validator_address: a,
          timestamp: header.time,
          signature: `ok:${CHAIN_ID}:${h}:${blockHash}`,
        })),
      });
    }
  }

  /** put a header back together after the test changed it, keeping its commit and the next header's link as they were */
  blockHashOf(h: number): string {
    return hex(fakeVerifier.headerHash(this.headers.get(h) as RpcHeader));
  }

  source(): LightBlockSource {
    return {
      signedHeader: async (h) => {
        ++this.fetches;
        const header = this.headers.get(h);
        const commit = this.commits.get(h);
        if (!header || !commit) throw new Error(`no block ${h}`);
        return { header: structuredClone(header), commit: structuredClone(commit) };
      },
      validatorSet: async (h) => {
        ++this.fetches;
        const s = this.sets.get(h);
        if (!s) throw new Error(`no validators for ${h}`);
        return structuredClone(s);
      },
      latestHeight: async () => this.latest,
    };
  }
}

function toRpc(v: FakeVal): ValidatorSet["validators"][number] {
  return {
    address: v.address,
    pub_key: { type: "fake", value: "" },
    voting_power: v.power.toString(),
  };
}

export const addr = (n: number): string => n.toString(16).padStart(40, "0").toUpperCase();
export const vals = (from: number, count: number, power = 10n): FakeVal[] =>
  Array.from({ length: count }, (_, i) => ({ address: addr(from + i), power }));
