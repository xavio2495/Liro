/** Every failure `@liro/envelope` can report. Stable strings: the UI and the demo script match on them. */
export const LiroErrorCode = {
  /** A caller argument is malformed (bad length, bad charset, duplicate recipient, ...). */
  INVALID_ARGUMENT: "INVALID_ARGUMENT",
  /** Manifest/envelope bytes do not parse, are not canonical, or have trailing data. */
  MALFORMED_MANIFEST: "MALFORMED_MANIFEST",

  /** The key resolver (REST) failed: transport/HTTP error, not "account has no key". Retry later; never treat as "not registered". */
  RESOLVER_FAILED: "RESOLVER_FAILED",

  // ---- seal side: recipient resolution (never falls back to ML-KEM-only) ----
  /** The resolver has no ML-KEM key, ML-DSA key or card for this address. */
  RECIPIENT_UNRESOLVED: "RECIPIENT_UNRESOLVED",
  /** The recipient card failed verification against the on-chain keys. */
  RECIPIENT_UNVERIFIED: "RECIPIENT_UNVERIFIED",
  /** The recipient card is older than `maxCardAgeMs` (cards carry only `issuedAt`). */
  CARD_TOO_OLD: "CARD_TOO_OLD",

  /** Seal side: `uploader.secretKey` does not belong to the ML-DSA-87 key registered on-chain for `uploader.address`. */
  UPLOADER_KEY_MISMATCH: "UPLOADER_KEY_MISMATCH",

  // ---- open side: authenticity, checked BEFORE any decryption ----
  /** The manifest names an uploader other than the `expectedUploader` the caller got from outside (the contract record). */
  UPLOADER_MISMATCH: "UPLOADER_MISMATCH",
  /** No ML-DSA-87 key could be resolved for `expectedUploader`. */
  UPLOADER_UNRESOLVED: "UPLOADER_UNRESOLVED",
  /** The ML-DSA-87 signature does not verify under `expectedUploader`'s on-chain key. */
  BAD_SIGNATURE: "BAD_SIGNATURE",
  /** H(manifest) differs from the hash anchored on-chain (`expectedManifestHash`). */
  MANIFEST_NOT_ANCHORED: "MANIFEST_NOT_ANCHORED",
  /** chainId / appId / purpose / docId differs from what the caller expects. */
  CONTEXT_MISMATCH: "CONTEXT_MISMATCH",
  /** manifest.epoch < `currentEpoch`: an old document replayed after a membership change. */
  EPOCH_STALE: "EPOCH_STALE",
  /** manifest.epoch > `currentEpoch`: the manifest is from an epoch the chain has not reached. */
  EPOCH_MISMATCH: "EPOCH_MISMATCH",
  /** The member set differs from the digest in the manifest, or from the caller's expected set. */
  SET_MISMATCH: "SET_MISMATCH",
  /** Our address is not in the manifest's member list. */
  NOT_A_RECIPIENT: "NOT_A_RECIPIENT",
  /** Our keys do not match the key hash recorded for us in the manifest (or are internally inconsistent). */
  KEY_MISMATCH: "KEY_MISMATCH",

  // ---- open side: integrity, after the checks above passed ----
  /** QoreSeal could not unwrap our entry although context and signature checked out: tampered entry. */
  ENTRY_UNWRAP_FAILED: "ENTRY_UNWRAP_FAILED",
  /** The unwrapped DEK does not match the signed key commitment (equivocation / wrong key). */
  COMMITMENT_FAILED: "COMMITMENT_FAILED",
  /** H(body ciphertext) differs from the signed hash. */
  BODY_HASH_MISMATCH: "BODY_HASH_MISMATCH",
  /** AES-256-GCM rejected the body after the commitment and hash checks passed. */
  BODY_DECRYPT_FAILED: "BODY_DECRYPT_FAILED",
  /** The plaintext or body ciphertext is larger than the limit for in-memory, single-shot AES-GCM. */
  BODY_TOO_LARGE: "BODY_TOO_LARGE",
  /** An unexpected exception (not a QoreSeal error) while unwrapping: a bug or a broken environment, not a forged file. */
  INTERNAL_ERROR: "INTERNAL_ERROR",
} as const;

export type LiroErrorCode = (typeof LiroErrorCode)[keyof typeof LiroErrorCode];

export class LiroError extends Error {
  readonly code: LiroErrorCode;
  /** Non-secret context, e.g. which field mismatched. Never contains key material or plaintext. */
  readonly details?: Record<string, string>;

  constructor(code: LiroErrorCode, message: string, details?: Record<string, string>) {
    super(message);
    this.name = "LiroError";
    this.code = code;
    if (details) this.details = details;
  }
}

export function isLiroError(err: unknown, code?: LiroErrorCode): err is LiroError {
  return err instanceof LiroError && (code === undefined || err.code === code);
}
