/**
 * The chain of trusted headers: from a pinned checkpoint to any later height, by CometBFT's light-client rules.
 *
 *  - The checkpoint is a (chain id, height, block hash) from the network profile. It is the one thing taken on trust.
 *  - Moving forward one block (adjacent): the new header's validators hash must be the trusted header's
 *    next-validators hash, and more than two thirds of that set's power must have signed.
 *  - Skipping ahead (non-adjacent): in addition, more than `trustLevel` (a third) of the TRUSTED next validator set's
 *    power must have signed the new commit, so a group of validators the trusted header knew vouches for the new set.
 *    When that overlap is missing the hop is split in half and each half verified (bisection).
 *  - Everything is bounded in time: a trusted header older than the trusting period is not trusted any more (the
 *    validators could have unbonded and sign anything); an expired chain refuses and a new checkpoint is needed.
 *  - It fails closed. Any gap, mismatch, short quorum, bad time or source error ends in a thrown ChainTrustError, and the
 *    trusted state moves only on a fully verified hop.
 *  - Heights below the newest trusted one are checked backwards, header by header, by the hash each block commits to
 *    for its predecessor.
 *
 * The cryptography (hashes, signatures) is a `CommitVerifier`: it reports facts, this file decides.
 */
import { bytesEqual, bytesToHex, fromHex } from "./bytes.js";
import { timeMs } from "./cometbft.js";
import type { CommitVerifier, RpcHeader, SignedHeader, ValidatorSet } from "./commit.js";
import type { HeaderSource, HeaderWarning, TrustedHeader } from "./header.js";

export type ChainErrorCode =
  | "EXPIRED"
  | "INVALID"
  | "NOT_ENOUGH_TRUST"
  | "TOO_OLD"
  | "GAP"
  | "SOURCE"
  | "LIMIT"
  | "FORK";

export class ChainTrustError extends Error {
  constructor(
    readonly code: ChainErrorCode,
    message: string,
  ) {
    super(`header chain: ${message}`);
    this.name = "ChainTrustError";
  }
}

/** Where light blocks come from. Untrusted: whatever it returns is verified. */
export interface LightBlockSource {
  signedHeader(height: number): Promise<SignedHeader>;
  validatorSet(height: number): Promise<ValidatorSet>;
  /** The highest height the node has committed. */
  latestHeight(): Promise<number>;
}

export interface Checkpoint {
  chainId: string;
  height: number;
  /** the block hash at that height, hex */
  hash: string;
}

export interface TrustLevel {
  numerator: bigint;
  denominator: bigint;
}

/** 14 days: two thirds of the 21-day unbonding period both QoreChain networks report. */
export const DEFAULT_TRUSTING_PERIOD_MS = 14 * 24 * 3600 * 1000;
/** The longest trusting period a chain accepts: 20 days, one day short of the 21-day unbonding period. */
export const MAX_TRUSTING_PERIOD_MS = 20 * 24 * 3600 * 1000;

export interface TrustedHeaderChainOptions {
  checkpoint: Checkpoint;
  verifier: CommitVerifier;
  source: LightBlockSource;
  /**
   * How long a trusted header stays trusted, in ms (default 14 days). It must stay below the validators' unbonding
   * period (21 days on diana and vladi): after it, validators can have left and still sign. Above 20 days is refused.
   */
  trustingPeriodMs?: number;
  /**
   * Further, independent nodes. After a header is verified from `source`, each witness is asked for the block at the
   * same height; a different block hash is a fork (or a lying source) and fails closed. A witness that cannot answer
   * is a warning, not a pass of anything. Only worth anything if the witness is operated independently.
   */
  witnesses?: readonly LightBlockSource[];
  /** how far ahead of this clock a header's time may be, in ms (default 10 s) */
  clockDriftMs?: number;
  /** the share of the trusted set's power that must vouch for a skipped-to header (default 1/3) */
  trustLevel?: TrustLevel;
  now?: () => number;
  /** the most light blocks one headerAt may fetch (default 200) */
  maxSteps?: number;
  /** the furthest back, in blocks, that a header is checked below the newest trusted one (default 20000) */
  maxBackwardSteps?: number;
}

interface Trusted {
  height: number;
  header: RpcHeader;
  hash: string;
  timeMs: number;
  nextValidators: ValidatorSet;
  warnings: HeaderWarning[];
}

const ONE_THIRD: TrustLevel = { numerator: 1n, denominator: 3n };

export class TrustedHeaderChain implements HeaderSource {
  private readonly clockDriftMs: number;
  private readonly trustLevel: TrustLevel;
  private readonly now: () => number;
  private readonly maxSteps: number;
  private readonly maxBackwardSteps: number;
  private readonly trustingPeriodMs: number;
  /** every header verified so far, by height */
  private readonly verified = new Map<number, Trusted>();
  private tip: Trusted | undefined;
  /** set when a witness disagrees: the chain refuses everything until a person starts a new one */
  private halted: ChainTrustError | undefined;
  private lock: Promise<unknown> = Promise.resolve();

  constructor(private readonly o: TrustedHeaderChainOptions) {
    this.clockDriftMs = o.clockDriftMs ?? 10_000;
    this.trustLevel = o.trustLevel ?? ONE_THIRD;
    this.now = o.now ?? Date.now;
    this.maxSteps = o.maxSteps ?? 200;
    this.maxBackwardSteps = o.maxBackwardSteps ?? 20_000;
    this.trustingPeriodMs = o.trustingPeriodMs ?? DEFAULT_TRUSTING_PERIOD_MS;
    if (!(this.trustingPeriodMs > 0) || this.trustingPeriodMs > MAX_TRUSTING_PERIOD_MS) {
      throw new RangeError(
        "the trusting period must be positive and at most 20 days (the unbonding period is 21)",
      );
    }
    if (
      !(this.trustLevel.numerator * 3n >= this.trustLevel.denominator) ||
      this.trustLevel.numerator >= this.trustLevel.denominator
    ) {
      throw new RangeError("the trust level must be at least 1/3 and below 1");
    }
  }

  /** The newest height this chain has verified, or undefined before the first use. */
  get trustedHeight(): number | undefined {
    return this.tip?.height;
  }

  /**
   * The newest verified header as a checkpoint, with its time. A client that stores it (and refreshes it at least
   * once per trusting period by using the chain) never needs the pinned checkpoint again.
   */
  latestTrusted(): (Checkpoint & { timeMs: number }) | undefined {
    const t = this.tip;
    return t
      ? { chainId: this.o.checkpoint.chainId, height: t.height, hash: t.hash, timeMs: t.timeMs }
      : undefined;
  }

  /** The verified header at exactly this height. Serialised: two callers never move the trusted state at once. */
  headerAt(height: number): Promise<TrustedHeader> {
    const run = this.lock.then(() => this.headerAtLocked(height));
    this.lock = run.catch(() => undefined);
    return run;
  }

  private async headerAtLocked(height: number): Promise<TrustedHeader> {
    if (this.halted) throw this.halted;
    if (!Number.isSafeInteger(height) || height < 1)
      throw new ChainTrustError("INVALID", "bad height");
    const tip = await this.init();
    const known = this.verified.get(height);
    if (known) return this.out(known);
    if (height > tip.height) {
      await this.forward(height);
      await this.crossCheck(height);
    } else {
      await this.backward(height);
    }
    const got = this.verified.get(height);
    if (!got) throw new ChainTrustError("INVALID", "verification did not reach the height");
    return this.out(got);
  }

  private out(t: Trusted): TrustedHeader {
    return {
      chainId: this.o.checkpoint.chainId,
      height: t.height,
      appHash: fromHex(t.header.app_hash),
      dataHash: fromHex(t.header.data_hash),
      lastResultsHash: fromHex(t.header.last_results_hash),
      time: t.header.time,
      warnings: t.warnings,
    };
  }

  // ---------------------------------------------------------------- the checkpoint

  private async init(): Promise<Trusted> {
    if (this.tip) return this.tip;
    const { checkpoint: cp, verifier } = this.o;
    const signed = await this.fetchSigned(cp.height);
    const hash = bytesToHex(verifier.headerHash(signed.header));
    if (hash !== cp.hash.toLowerCase().replace(/^0x/, "")) {
      throw new ChainTrustError(
        "INVALID",
        "the header at the checkpoint height is not the pinned block",
      );
    }
    this.checkHeaderBasics(signed.header, cp.height);
    const t = await this.makeTrusted(signed, hash, []);
    this.tip = t;
    this.verified.set(t.height, t);
    return t;
  }

  /** A trusted state for a header whose validity was already established; fetches and checks its next set. */
  private async makeTrusted(
    signed: SignedHeader,
    hash: string,
    warnings: HeaderWarning[],
    own?: ValidatorSet,
  ): Promise<Trusted> {
    const header = signed.header;
    const height = Number(header.height);
    // when the header says its next set has the same hash as its own, the set it signs with is the next one too: no
    // second fetch (the hash check below still verifies the set that is used)
    const nextValidators =
      own && lower(header.next_validators_hash) === lower(header.validators_hash)
        ? own
        : await this.fetchSet(height + 1);
    if (
      bytesToHex(this.o.verifier.validatorSetHash(nextValidators)) !==
      lower(header.next_validators_hash)
    ) {
      throw new ChainTrustError(
        "INVALID",
        `the validator set at ${height + 1} is not the header's next set`,
      );
    }
    return { height, header, hash, timeMs: timeMs(header.time), nextValidators, warnings };
  }

  // ---------------------------------------------------------------- forward: adjacent, skipping, bisection

  private async forward(target: number): Promise<void> {
    const latest = await this.o.source.latestHeight().catch((e: unknown) => {
      throw new ChainTrustError("SOURCE", `cannot read the latest height: ${String(e)}`);
    });
    if (target > latest)
      throw new ChainTrustError(
        "GAP",
        `height ${target} has not been committed yet (latest ${latest})`,
      );
    const pending = [target];
    let steps = 0;
    while (pending.length > 0) {
      if (++steps > this.maxSteps)
        throw new ChainTrustError("LIMIT", "too many light blocks needed");
      const tip = this.tip as Trusted;
      const h = pending[pending.length - 1] as number;
      try {
        const next = await this.verifyStep(tip, h);
        this.tip = next;
        this.verified.set(next.height, next);
        pending.pop();
      } catch (e) {
        if (e instanceof ChainTrustError && e.code === "NOT_ENOUGH_TRUST") {
          const pivot = tip.height + Math.floor((h - tip.height) / 2);
          if (pivot <= tip.height || pivot >= h) {
            throw new ChainTrustError(
              "INVALID",
              `no overlap with the trusted validators even between ${tip.height} and ${h}`,
            );
          }
          pending.push(pivot);
        } else {
          throw e;
        }
      }
    }
  }

  /** One hop from a trusted header to the header at `height`. Returns the new trusted state or throws. */
  private async verifyStep(trusted: Trusted, height: number): Promise<Trusted> {
    const { verifier, checkpoint } = this.o;
    const chainId = checkpoint.chainId;
    const now = this.now();
    if (now >= trusted.timeMs + this.trustingPeriodMs) {
      throw new ChainTrustError(
        "EXPIRED",
        `the trusted header at ${trusted.height} is older than the trusting period`,
      );
    }
    const signed = await this.fetchSigned(height);
    // the set that signs this block is the one the trusted header announced when the hashes agree: reuse it, no fetch
    const own =
      lower(signed.header.validators_hash) === lower(trusted.header.next_validators_hash)
        ? trusted.nextValidators
        : await this.fetchSet(height);
    const header = signed.header;
    this.checkHeaderBasics(header, height);
    if (height <= trusted.height)
      throw new ChainTrustError("INVALID", "not newer than the trusted header");
    const t = timeMs(header.time);
    if (!(t > trusted.timeMs))
      throw new ChainTrustError("INVALID", "header time does not move forward");
    if (t > now + this.clockDriftMs)
      throw new ChainTrustError("INVALID", "header time is in the future");

    const hash = verifier.headerHash(header);
    if (bytesToHex(verifier.validatorSetHash(own)) !== lower(header.validators_hash)) {
      throw new ChainTrustError("INVALID", "the validator set is not the header's validators hash");
    }
    const facts = await verifier.inspect(signed, own, chainId);
    if (facts.commitHeight !== height)
      throw new ChainTrustError("INVALID", "the commit is for another height");
    if (!bytesEqual(facts.commitBlockHash, hash)) {
      throw new ChainTrustError("INVALID", "the commit does not sign this header");
    }
    if (!(facts.signedPower * 3n > facts.totalPower * 2n)) {
      throw new ChainTrustError("INVALID", "less than two thirds of the voting power signed");
    }
    const warnings: HeaderWarning[] = [];
    if (facts.invalidSignatures > 0)
      warnings.push({ height, kind: "invalid-signatures", count: facts.invalidSignatures });
    if (facts.unknownValidators > 0)
      warnings.push({ height, kind: "unknown-validators", count: facts.unknownValidators });

    if (height === trusted.height + 1) {
      if (lower(header.validators_hash) !== lower(trusted.header.next_validators_hash)) {
        throw new ChainTrustError(
          "INVALID",
          "the next block's validators are not the ones the trusted header announced",
        );
      }
    } else {
      const t2 = await verifier.inspect(signed, trusted.nextValidators, chainId);
      if (t2.invalidSignatures > 0 && !warnings.some((w) => w.kind === "invalid-signatures")) {
        warnings.push({ height, kind: "invalid-signatures", count: t2.invalidSignatures });
      }
      const { numerator, denominator } = this.trustLevel;
      if (!(t2.signedPower * denominator > t2.totalPower * numerator)) {
        throw new ChainTrustError(
          "NOT_ENOUGH_TRUST",
          `too few of the trusted validators signed ${height}`,
        );
      }
    }
    return this.makeTrusted(signed, bytesToHex(hash), warnings, own);
  }

  // ---------------------------------------------------------------- witnesses

  /** Ask every witness for the block at `height`: the same hash, or a fork. An unreachable witness is a warning. */
  private async crossCheck(height: number): Promise<void> {
    const witnesses = this.o.witnesses ?? [];
    const t = this.verified.get(height);
    if (!t || witnesses.length === 0) return;
    for (const w of witnesses) {
      let theirs: string;
      try {
        theirs = bytesToHex(this.o.verifier.headerHash((await w.signedHeader(height)).header));
      } catch {
        t.warnings = [...t.warnings, { height, kind: "witness-unreachable", count: 1 }];
        continue;
      }
      if (theirs !== t.hash) {
        // one of the two nodes is lying, and this chain cannot tell which: nothing it holds is trusted any more
        this.verified.clear();
        this.tip = undefined;
        this.halted = new ChainTrustError(
          "FORK",
          `a witness reports a different block at height ${height}`,
        );
        throw this.halted;
      }
    }
  }

  // ---------------------------------------------------------------- backward

  /** Verify a header below the newest trusted ones by the hash chain, from the lowest trusted header above it. */
  private async backward(height: number): Promise<void> {
    let anchorHeight = Infinity;
    for (const h of this.verified.keys()) if (h > height && h < anchorHeight) anchorHeight = h;
    const anchor = this.verified.get(anchorHeight);
    if (!anchor)
      throw new ChainTrustError("INVALID", "no trusted header above the requested height");
    if (anchorHeight - height > this.maxBackwardSteps) {
      throw new ChainTrustError(
        height < this.o.checkpoint.height ? "TOO_OLD" : "LIMIT",
        `height ${height} is more than ${this.maxBackwardSteps} blocks below the oldest trusted header (${anchorHeight}): too far to check backwards`,
      );
    }
    let above = anchor;
    for (let h = anchorHeight - 1; h >= height; --h) {
      const signed = await this.fetchSigned(h);
      this.checkHeaderBasics(signed.header, h);
      const hash = bytesToHex(this.o.verifier.headerHash(signed.header));
      if (lower(above.header.last_block_id.hash) !== hash) {
        throw new ChainTrustError(
          "INVALID",
          `the header at ${h} is not the block ${h + 1} builds on`,
        );
      }
      // a hash chain proves the header; its next-validators set is not needed again and the time order is checked
      if (!(timeMs(signed.header.time) < above.timeMs))
        throw new ChainTrustError("INVALID", "header time does not move forward");
      const t: Trusted = {
        height: h,
        header: signed.header,
        hash,
        timeMs: timeMs(signed.header.time),
        nextValidators: { validators: [] },
        warnings: [],
      };
      this.verified.set(h, t);
      above = t;
    }
  }

  // ---------------------------------------------------------------- fetching, checked

  private checkHeaderBasics(header: RpcHeader, height: number): void {
    if (header.chain_id !== this.o.checkpoint.chainId)
      throw new ChainTrustError("INVALID", "header of another chain");
    if (Number(header.height) !== height)
      throw new ChainTrustError("INVALID", "header of another height");
  }

  private async fetchSigned(height: number): Promise<SignedHeader> {
    try {
      return await this.o.source.signedHeader(height);
    } catch (e) {
      throw new ChainTrustError("SOURCE", `cannot fetch the header at ${height}: ${String(e)}`);
    }
  }

  private async fetchSet(height: number): Promise<ValidatorSet> {
    try {
      return await this.o.source.validatorSet(height);
    } catch (e) {
      throw new ChainTrustError("SOURCE", `cannot fetch the validators at ${height}: ${String(e)}`);
    }
  }
}

const lower = (s: string): string => s.toLowerCase().replace(/^0x/, "");
