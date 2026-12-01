// TEST-ONLY entry point (`@liro/envelope/testing`). It is deliberately not re-exported from the package root:
// sealing with caller-supplied entropy makes the document key and the body nonce predictable, and reusing one
// entropy value reuses an AES-GCM key and nonce. Never import this from production code.
import { sealDocument, testEntropyLength } from "./document.js";
import type { SealDocumentParams, SealedDocument } from "./types.js";

export { testEntropyLength };

/** Seal with fixed entropy (`testEntropyLength(recipients.length)` bytes) so the output is reproducible in tests and the demo. */
export function sealDocumentWithEntropy(
  params: Omit<SealDocumentParams, "testEntropy">,
  entropy: Uint8Array,
): Promise<SealedDocument> {
  return sealDocument({ ...params, testEntropy: entropy });
}
