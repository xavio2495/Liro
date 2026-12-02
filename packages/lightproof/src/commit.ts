/**
 * The shapes CometBFT's RPC returns for headers, commits and validator sets, and the `CommitVerifier` interface that
 * turns one of them into FACTS. The trust rules (what counts as enough power, which validator set to ask) live in
 * `chain.ts`; a verifier only reports what it found, so it can be a hand-written one, a library, or a test double.
 */

export interface RpcBlockId {
  hash: string;
  parts: { total: number; hash: string };
}

export interface RpcHeader {
  version: { block: string; app?: string };
  chain_id: string;
  height: string;
  time: string;
  last_block_id: RpcBlockId;
  last_commit_hash: string;
  data_hash: string;
  validators_hash: string;
  next_validators_hash: string;
  consensus_hash: string;
  app_hash: string;
  last_results_hash: string;
  evidence_hash: string;
  proposer_address: string;
}

export interface RpcCommitSig {
  /** 1 absent, 2 commit (a vote for the block), 3 nil */
  block_id_flag: number;
  validator_address: string;
  timestamp: string;
  signature: string | null;
}

export interface RpcCommit {
  height: string;
  round: number;
  block_id: RpcBlockId;
  signatures: RpcCommitSig[];
}

export interface RpcValidator {
  address: string;
  pub_key: { type: string; value: string };
  voting_power: string;
  proposer_priority?: string;
}

export interface SignedHeader {
  header: RpcHeader;
  commit: RpcCommit;
}

export interface ValidatorSet {
  validators: RpcValidator[];
}

/** What a verifier found when it checked one commit against one validator set. */
export interface CommitFacts {
  /** the hash of the block the commit says it signed */
  commitBlockHash: Uint8Array;
  /** the height the commit says it is for */
  commitHeight: number;
  /** voting power of the supplied set's validators whose signature on the block verified (each counted once) */
  signedPower: bigint;
  /** voting power of the whole supplied set */
  totalPower: bigint;
  /** signatures that claim to be from a validator of the set and did not verify */
  invalidSignatures: number;
  /** signatures from addresses that are not in the supplied set */
  unknownValidators: number;
}

export interface CommitVerifier {
  /** The hash of a header recomputed from its fields: what a commit must have signed as the block id. */
  headerHash(header: RpcHeader): Uint8Array;
  /** The hash of a validator set recomputed from its members: what a header's validators hashes must equal. */
  validatorSetHash(set: ValidatorSet): Uint8Array;
  /**
   * Check `signed.commit` against `validators` for the chain `chainId`. The set need not be the header's own: the
   * header chain also asks it about the previously trusted set (trusting-period verification). It reports, it does
   * not decide: a bad signature is counted, not thrown, so power is tallied from the good ones only.
   */
  inspect(signed: SignedHeader, validators: ValidatorSet, chainId: string): Promise<CommitFacts>;
}
