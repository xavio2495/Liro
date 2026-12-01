// The ONE place the Liro constants live. The signer, the web app and the docs import them from here; a test fails
// if a second copy of the contract address, the code hash or the chain id appears in any source file.
import { MAX_RECIPIENTS } from "@qorechain/qoreseal";

/** What every document and every check is bound to. */
export const LIRO = Object.freeze({
  /** Cosmos chain id. Testnet only: nothing here is reviewed for mainnet. */
  chainId: "qorechain-diana",
  /** EVM chain id of the same network. */
  evmChainId: 9800,
  appId: "liro",
  purpose: "dataroom/doc",
} as const);

/** The deployed LiroDataRoom on diana (deploy tx 0xbcdefa32…, block 11102467). A redeploy changes the address AND the code hash. */
export const DEFAULT_DEPLOYMENT = Object.freeze({
  contract: "0x201182cf11d32f379ad340202b4130b1cd12dea0",
  /** keccak256 of the deployed runtime code. The owner is an immutable, so this pins THIS deployment, not just the source. */
  codeHash: "0x6deea3c07a31766623ca578b9a0a10a614b5ecdecf37e337e126dfa7d9e8619c",
  /** The account that owns the room and signs every manifest (qor1 form of the owner of the contract above). */
  owner: "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt",
  /**
   * Fingerprint of the owner's ML-DSA-87 public key as registered on chain (`mldsaKeyFingerprint`). A verifier that
   * pins it does not have to trust the gateway's answer for the owner's key. If the owner rotates that key, every
   * existing document stops verifying until this pin is updated: that is the point of a pin.
   */
  ownerKeyFingerprint: "0xaf65e5af4b0ae88986fc2b65a5489b76aa2ccceb1354650fe2ed5ddf612d66f7",
  /** First block that can hold a room event: where an explorer starts scanning. */
  startBlock: 11_102_467,
} as const);

const DAY_MS = 24 * 60 * 60 * 1000;

/** Recipient cards carry only an issue date, so Liro enforces a maximum age itself. */
export const CARD_AGE = Object.freeze({
  defaultMs: 30 * DAY_MS,
  /** No caller may widen the window beyond this. */
  maxMs: 365 * DAY_MS,
} as const);

/** Whole-file, in-memory limits (the cipher is single-shot AES-256-GCM). */
export const FILE_LIMITS = Object.freeze({
  bodyBytes: 64 * 1024 * 1024,
  envelopeBytes: 8 * 1024 * 1024,
  cardBytes: 1024 * 1024,
} as const);

/** Largest member set QoreSeal can wrap to. */
export const MAX_MEMBERS = MAX_RECIPIENTS;

/**
 * One timeout and retry policy for every network call, in the signer and in the browser:
 * 15 s per request, 3 attempts (the first try and two retries, 400 ms then 800 ms apart) for idempotent reads only;
 * a request that sends a transaction is never retried. Worst case for one read is about 46 s.
 */
export const NETWORK_POLICY = Object.freeze({
  requestTimeoutMs: 15_000,
  attempts: 3,
  baseDelayMs: 400,
  inclusionTimeoutMs: 60_000,
  inclusionPollMs: 1_500,
} as const);
