import type { RecipientCard, SealKeyPair } from "@qorechain/qoreseal";
import { CARD_AGE } from "./config.js";

export const MANIFEST_VERSION = 1;
export const DEFAULT_MAX_CARD_AGE_MS: number = CARD_AGE.defaultMs;

/** What a document is bound to. Everything here ends up in the signed manifest and the wrap KDF. */
export interface DocContext {
  /** Cosmos chain id, e.g. `qorechain-diana`. QoreSeal charset `[A-Za-z0-9._-]{1,64}`. */
  chainId: string;
  /** Application id, e.g. `liro`. Charset `[a-z0-9._-]{1,64}`. */
  appId: string;
  /** What the data is for, e.g. `dataroom/doc`. QoreSeal charset `[A-Za-z0-9._:/-]{1,128}`. */
  purpose: string;
  /** 32-byte document id (unique per document). */
  docId: Uint8Array;
  /** Membership epoch. Bump it whenever the member set changes; re-seal under the new epoch. */
  epoch: bigint;
}

/** One entry of the signed member list. Sorted by `address` (bytewise UTF-8) and unique. */
export interface ManifestMember {
  /** `qor1…` account address. */
  address: string;
  /** H(ek ‖ x25519 pk): see `memberKeyHash`. Binds the entry to the recipient's published keys. */
  keyHash: Uint8Array;
  /** A QoreSeal envelope (hybrid, one recipient) whose plaintext is the 32-byte DEK. */
  entry: Uint8Array;
}

export interface BodyRef {
  /** AES-256-GCM nonce, 12 bytes. */
  nonce: Uint8Array;
  /** H(body ciphertext incl. tag), 32 bytes. */
  hash: Uint8Array;
  /** Ciphertext length in bytes. */
  size: number;
  /** Where the ciphertext blob lives (IPFS/S3/URL). Not secret, may be empty. */
  uri: string;
}

/** The signed document header. Canonical bytes: `encodeManifest`. */
export interface Manifest extends DocContext {
  version: typeof MANIFEST_VERSION;
  /** `qor1…` address the uploader claims. Informational: openDocument checks it equals the externally supplied `expectedUploader`; the key is resolved on-chain, NEVER carried here. */
  uploader: string;
  /** H(sorted (address, keyHash) list). Bound into every wrap's KDF info. */
  memberSetDigest: Uint8Array;
  members: ManifestMember[];
  body: BodyRef;
  /** H("liro/v1/key-commit" ‖ DEK). Checked in constant time after unwrapping. */
  keyCommitment: Uint8Array;
  /** Unix seconds. Informational: it is signed, not trusted for ordering. */
  createdAt: bigint;
}

/** Manifest plus its ML-DSA-87 signature. This is what goes on-chain/in the room. */
export interface Envelope {
  manifest: Manifest;
  /** ML-DSA-87 signature over `manifestSignBytes(manifest)` (4627 bytes). */
  signature: Uint8Array;
}

/** What the chain registry (x/pqc, via REST) knows about an account. dev-2 implements `KeyResolver`. */
export interface RegistryEntry {
  address: string;
  /** ML-KEM-1024 key registered at `/qorechain/pqc/v1/kem/{address}` (1568 bytes). Absent when not registered. */
  mlkemPublicKey?: Uint8Array;
  /** ML-DSA-87 key registered at `/qorechain/pqc/v1/account/{address}` (2592 bytes). Absent when not registered. */
  mldsaPublicKey?: Uint8Array;
  /** Signed recipient card carrying the X25519 key. Optional: uploaders and openers need no card. */
  card?: RecipientCard;
}

/**
 * The seam to the chain. Injected so tests stay offline.
 * Return `null` when the account has no such registration. Throw only on transport errors.
 */
export interface KeyResolver {
  resolve(address: string): Promise<RegistryEntry | null>;
}

export interface UploaderKey {
  /** `qor1…` address, must be the account whose ML-DSA-87 key is registered on-chain. */
  address: string;
  /** ML-DSA-87 secret key (4896 bytes). Lives in the signer, not in a web page. */
  secretKey: Uint8Array;
}

export interface SealDocumentParams {
  context: DocContext;
  plaintext: Uint8Array;
  /** Full member set for this epoch, as `qor1…` addresses (no duplicates, 1..MAX). Resolved and verified via `resolver`. */
  recipients: string[];
  uploader: UploaderKey;
  resolver: KeyResolver;
  /** Where the body ciphertext will be stored. Default "". The literal `{bodyHash}` is replaced by the lowercase hex (no 0x) of H(body ciphertext), e.g. `liro:body/{bodyHash}`. */
  bodyUri?: string;
  /** Max recipient-card age. Default 30 days (`DEFAULT_MAX_CARD_AGE_MS`). */
  maxCardAgeMs?: number;
  /** Clock for card-age checks and `createdAt`. Default `Date.now`. */
  now?: () => number;
  /** Largest plaintext accepted, bytes. Default `FILE_LIMITS.bodyBytes` (64 MiB): the cipher runs in memory in one shot. */
  maxBodyBytes?: number;
  /** Registry lookups in flight at once while resolving recipients (default 8, at most 32). */
  concurrency?: number;
  /**
   * TEST ONLY: all randomness (DEK, body nonce, QoreSeal per-recipient entropy) drawn from these bytes.
   * Length: `testEntropyLength(recipients)`. Never set in production.
   */
  testEntropy?: Uint8Array;
}

export interface SealedDocument {
  envelope: Envelope;
  /** AES-256-GCM ciphertext (with tag). Store off-chain; `envelope.manifest.body.hash` pins it. */
  bodyCiphertext: Uint8Array;
}

/**
 * What the opener already knows. NOTHING here may be read out of the manifest: in the app
 * `expectedUploader`, `expectedManifestHash` and `currentEpoch` come from the DataRoom contract's
 * record for the docId; chainId/appId/purpose are the app's constants.
 */
export interface ExpectedContext {
  chainId: string;
  appId: string;
  purpose: string;
  /** Uploader `qor1…` address from the on-chain record. The signature is verified under THIS account's key. */
  expectedUploader: string;
  /** Current membership epoch from the contract. manifest.epoch must equal it (older: EPOCH_STALE). */
  currentEpoch: bigint;
  /** H(manifest) from the on-chain record (`manifestHash`). REQUIRED: a manifest the contract does not anchor is MANIFEST_NOT_ANCHORED. */
  expectedManifestHash: Uint8Array;
  /** The document id the caller asked for (32 bytes). REQUIRED: the manifest's docId must equal it (else CONTEXT_MISMATCH). */
  docId: Uint8Array;
  /** `memberSetDigest` from the on-chain record. REQUIRED: the manifest's digest must equal it (else SET_MISMATCH). */
  expectedMemberSetDigest: Uint8Array;
  /** Optional, for a UI that knows the member list: the manifest's member addresses must be exactly this set (else SET_MISMATCH). */
  members?: string[];
}

export interface OpenDocumentParams {
  envelope: Envelope;
  bodyCiphertext: Uint8Array;
  expected: ExpectedContext;
  /** Our identity: the `qor1…` address and the QoreSeal keys derived from our seed (never expanded keys alone). */
  me: { address: string; keys: SealKeyPair };
  /** Resolves `expected.expectedUploader`'s ML-DSA-87 key from the chain registry. */
  resolver: KeyResolver;
  /** Largest body ciphertext accepted, bytes. Default `FILE_LIMITS.bodyBytes` (64 MiB): the cipher runs in memory in one shot. */
  maxBodyBytes?: number;
}

export interface OpenedDocument {
  plaintext: Uint8Array;
  context: DocContext;
  uploader: string;
  /** The members the uploader signed for, in manifest order. */
  members: string[];
}
