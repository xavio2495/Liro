// TEST-ONLY entry point (`@liro/envelope/testing`). It is deliberately not re-exported from the package root and
// nothing in the production modules imports QoreSeal's own testing entry: sealing with caller-supplied entropy makes
// the document key and the body nonce predictable, and reusing one entropy value reuses an AES-GCM key and nonce.
// Never import this from production code.
import { sealEntropyLength, sealWithEntropy } from "@qorechain/qoreseal/testing";
import { type SealRandomness, sealDocumentWith } from "./document.js";
import { BODY_NONCE_LENGTH, DEK_LENGTH } from "./encoding.js";
import { LiroError } from "./errors.js";
import type { SealDocumentParams, SealedDocument } from "./types.js";
import { deriveLinkSecretWith, type LinkSecretInput } from "./v2/links.js";

/** Bytes of QoreSeal test entropy for one hybrid, single-recipient entry. */
const ENTRY_ENTROPY = sealEntropyLength("hybrid", 1);

/** Bytes of entropy a seal consumes for `n` recipients: 32 (data key) + 12 (body nonce) + n x one entry. */
export function testEntropyLength(n: number): number {
  return DEK_LENGTH + BODY_NONCE_LENGTH + n * ENTRY_ENTROPY;
}

class FixedRandomness implements SealRandomness {
  private off = 0;
  constructor(private readonly fixed: Uint8Array) {}
  take(n: number): Uint8Array {
    if (this.off + n > this.fixed.length) {
      throw new LiroError("INVALID_ARGUMENT", "not enough test entropy");
    }
    const out = this.fixed.slice(this.off, this.off + n);
    this.off += n;
    return out;
  }
  sealEntry(args: Parameters<SealRandomness["sealEntry"]>[0]): Uint8Array {
    return sealWithEntropy(args, this.take(ENTRY_ENTROPY));
  }
  assertDrained(): void {
    if (this.off !== this.fixed.length) {
      throw new LiroError("INVALID_ARGUMENT", "test entropy has unused bytes");
    }
  }
}

/** Seal with fixed entropy (`testEntropyLength(recipients.length)` bytes) so the output is reproducible in tests and the demo. */
export function sealDocumentWithEntropy(
  params: SealDocumentParams,
  entropy: Uint8Array,
): Promise<SealedDocument> {
  const need = testEntropyLength(params.recipients?.length ?? 0);
  if (!(entropy instanceof Uint8Array) || entropy.length !== need) {
    return Promise.reject(new LiroError("INVALID_ARGUMENT", `testEntropy must be ${need} bytes`));
  }
  return sealDocumentWith(params, new FixedRandomness(entropy));
}

/**
 * Link secret derivation with the SMALL Argon2 test profile (a few KiB), for tests and vector checks only. The
 * production `deriveLinkSecret` never accepts it, so no caller can pass it by accident.
 */
export function deriveLinkSecretTestProfile(i: LinkSecretInput): Uint8Array {
  return deriveLinkSecretWith(i, true);
}
