import { LiroError } from "./errors.js";
import type {
  OpenDocumentParams,
  OpenedDocument,
  SealDocumentParams,
  SealedDocument,
} from "./types.js";

/** Bytes of test entropy `sealDocument` consumes for `n` recipients: 32 (DEK) + 12 (body nonce) + n × 124 (QoreSeal, hybrid, 1 recipient). */
export function testEntropyLength(n: number): number {
  return 32 + 12 + n * 124;
}

/**
 * Seal `plaintext` to `recipients` (addresses), once for the body and once per recipient for the DEK.
 * Order of work (all failures are `LiroError`):
 *  1. validate context/args; resolve every recipient via `resolver` (RECIPIENT_UNRESOLVED), verify its card against the
 *     on-chain keys (RECIPIENT_UNVERIFIED), enforce `maxCardAgeMs` (CARD_TOO_OLD). Never falls back to ML-KEM-only.
 *  2. DEK ← random; body ← AES-256-GCM(DEK, nonce, AAD = contextHash); keyCommitment ← H(DEK).
 *  3. per recipient: QoreSeal.seal(hybrid, plaintext = DEK, purpose = wrapPurpose(transcript)) → entry.
 *  4. manifest ← {context, members (sorted), body ref, commitment}; signature ← ML-DSA-87(manifestSignBytes).
 */
export async function sealDocument(_params: SealDocumentParams): Promise<SealedDocument> {
  throw new LiroError("INVALID_ARGUMENT", "sealDocument: not implemented yet");
}

/**
 * Open a document. Check order is fixed; a wrong context never reaches QoreSeal:
 *  1. manifest.uploader === expected.expectedUploader (UPLOADER_MISMATCH)
 *  2. resolve expectedUploader's ML-DSA-87 key (UPLOADER_UNRESOLVED); verify signature (BAD_SIGNATURE)
 *  3. H(manifest) === expectedManifestHash if given (MANIFEST_NOT_ANCHORED)
 *  4. chainId/appId/purpose/docId vs expected (CONTEXT_MISMATCH); members vs expected & vs digest (SET_MISMATCH)
 *  5. epoch: < currentEpoch → EPOCH_STALE, > → EPOCH_MISMATCH
 *  6. find our entry (NOT_A_RECIPIENT); our keys vs recorded keyHash (KEY_MISMATCH)
 *  7. H(body ct) === signed hash (BODY_HASH_MISMATCH)
 *  8. QoreSeal.open(entry) (ENTRY_UNWRAP_FAILED); key commitment, constant time (COMMITMENT_FAILED)
 *  9. AES-256-GCM decrypt (BODY_DECRYPT_FAILED)
 */
export async function openDocument(_params: OpenDocumentParams): Promise<OpenedDocument> {
  throw new LiroError("INVALID_ARGUMENT", "openDocument: not implemented yet");
}
