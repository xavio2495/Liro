/**
 * @liro/lightproof: read QoreChain state without trusting the node that answers.
 *
 * Two halves:
 *  1. PROOFS (this package): an ICS23 verifier for the two trees under the app hash (the IAVL tree inside a module
 *     store, and the simple merkle tree of module stores), the keys of the stores Liro reads (EVM code hash and
 *     storage words, the x/pqc key registry), and the storage layout of LiroRooms, so a verified read of the right
 *     slots is a verified read of `getRoom`, `getDocument`, `anchorAt`, `roleIntervalOf`, `isRevoked`, `docsPage`
 *     and `logHeadOf`. Hashing is @noble/hashes.
 *  2. HEADERS (plugs in through `HeaderSource`): a proof only says "this value is under app hash X". X is worth
 *     something when it came out of a block header whose commit was verified. A `HeaderSource` must hand back only
 *     such headers; `LightReader` asks it for the header at state height + 1 (the app hash of the state after block N
 *     is in the header of block N + 1) and checks the chain id and height before it uses the hash.
 *
 * Trust settings: the trusting period defaults to 14 days (two thirds of the 21-day unbonding period both networks
 * report) and is refused above 20; the checkpoint comes from the network profile and must be refreshed out of band
 * once it is older than the trusting period (see ProfileLightClient in @liro/envelope for the procedure).
 *
 * Open limit, stated plainly: a witness cross-check (asking a second, independent node for the same block) needs a
 * second operator, and only one public operator serves QoreChain's endpoints. `witnessRpcs` lets a user configure a
 * node of their own; without one the report says "No independent witness", and a node that lies consistently to this
 * client is not noticed.
 *
 * What it does not do: events are not in the header, so a log cannot be proven (the per-room `logHead` in contract
 * state can, and `rooms.logHeadOf` reads it); consensus signatures are classical Ed25519, so this is not
 * post-quantum; the registry key layout is the chain's, found by probing, and the module stores keep only recent
 * heights (a testnet node prunes old ones).
 */
export { bytesEqual, bytesToHex, fromHex, toHex0x } from "./bytes.js";
export {
  type ChainErrorCode,
  ChainTrustError,
  type Checkpoint,
  DEFAULT_TRUSTING_PERIOD_MS,
  type LightBlockSource,
  MAX_TRUSTING_PERIOD_MS,
  TrustedHeaderChain,
  type TrustedHeaderChainOptions,
  type TrustLevel,
} from "./chain.js";
export {
  createLightClient,
  gatewayReport,
  type LightClient,
  type LightClientOptions,
  openLightClient,
  type ReportLevel,
  type TrustReport,
  trustReport,
} from "./client.js";
export {
  addressOf,
  deterministicResultBytes,
  headerHash,
  merkleRoot,
  nativeCommitVerifier,
  precommitSignBytes,
  timeMs,
  validatorSetHash,
} from "./cometbft.js";
export type {
  CommitFacts,
  CommitVerifier,
  RpcBlockId,
  RpcCommit,
  RpcCommitSig,
  RpcHeader,
  RpcValidator,
  SignedHeader,
  ValidatorSet,
} from "./commit.js";
export { type StoreProof, verifyStoreProof } from "./commitment.js";
export { EVM_STORE, evmCodeHashKey, evmStorageKey, storedWord } from "./evm.js";
export {
  type CheckpointAge,
  checkpointFreshness,
  type Freshness,
  type FreshnessLimits,
} from "./freshness.js";
export {
  fixedHeaders,
  type HeaderSource,
  type HeaderWarning,
  type TrustedHeader,
} from "./header.js";
export {
  type CommitmentProof,
  type ExistenceProof,
  existenceRoot,
  IAVL_SPEC,
  type NonExistenceProof,
  nonExistenceRoot,
  ProofError,
  type ProofSpec,
  parseCommitmentProof,
  TENDERMINT_SPEC,
  verifyExistence,
  verifyNonExistence,
} from "./ics23.js";
export * as rooms from "./layout.js";
export {
  liveProbe,
  type ProbeCheck,
  type ProbeExpectation,
  type ProbeOptions,
  type ProbeReport,
  type ProbeStatus,
} from "./liveprobe.js";
export {
  type CheckpointStore,
  chooseCheckpoint,
  type IdbFactoryLike,
  indexedDbCheckpointStore,
  memoryCheckpointStore,
  type PinnedCheckpoint,
  type StoredCheckpoint,
  saveProgress,
} from "./persist.js";
export {
  bech32Encode,
  PQC_STORE,
  type PqcEntry,
  parsePqcEntry,
  pqcAccountKey,
  pqcKemKey,
} from "./pqc.js";
export {
  LightReader,
  type LightReaderOptions,
  type SlotReader,
  tableSlotReader,
  type Verified,
} from "./reader.js";
export {
  latestHeight,
  type ProofSource,
  type RpcOptions,
  rpcLightBlockSource,
  rpcProofSource,
  storeProofFromEthGetProof,
} from "./source.js";
export {
  confirmRotation,
  type DecodedMessage,
  decodeTxMessages,
  type ExecTxResult,
  ROTATE_PQC_KEY_TYPE_URL,
  type RotationFacts,
  rpcTxSource,
  type TxFacts,
  type TxInclusionRequest,
  TxProofError,
  type TxSource,
  verifyTxInclusion,
} from "./txproof.js";
