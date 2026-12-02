// Signing and verifying a manifest (SPEC-ENVELOPE-V2 §10.2): ML-DSA-87, hedged, over str("liro/v2/manifest-sig") ‖ manifestBytes.
import { mldsa87 } from "@qorechain/pqc";
import { domain } from "../domains.js";
import { concat } from "./bytes.js";
import { W } from "./codec.js";

/** The bytes the signature covers: str("liro/v2/manifest-sig") ‖ manifestBytes. */
export const signedBytes = (manifestBytes: Uint8Array): Uint8Array =>
  concat(new W().str(domain("MANIFEST_SIG")).done(), manifestBytes);

/** ML-DSA-87, HEDGED (fresh randomness each time): two signatures of one manifest differ (SEC-09). */
export function signManifest(secretKey: Uint8Array, manifestBytes: Uint8Array): Uint8Array {
  return mldsa87.sign(secretKey, signedBytes(manifestBytes), { hedged: true });
}
export const verifyManifestSignature = (
  publicKey: Uint8Array,
  manifestBytes: Uint8Array,
  signature: Uint8Array,
): boolean => {
  try {
    return mldsa87.verify(publicKey, signedBytes(manifestBytes), signature);
  } catch {
    return false;
  }
};
