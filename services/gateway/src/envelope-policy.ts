// The two pure functions the gateway takes from the envelope package (its light `/pure` subpath: no QoreSeal, no node
// built-ins). They keep the gateway and the page in agreement about what a valid size and a valid envelope are.
import { isPaddedSize, manifestHashOfEnvelope } from "@liro/envelope/pure";
import type { BlobRole } from "./store.js";

const MIB = 1024 * 1024;

/** Valid ciphertext sizes per role (Padme classes for bodies, 1..8 MiB for envelopes), plus a small cap on requests. */
export const envelopeSizePolicy = (role: BlobRole, size: number): boolean =>
  isPaddedSize(role, size) && (role !== "request" || size <= MIB);

/** The manifest hash of an envelope as 64 lowercase hex characters, or an Error when it is not a canonical v2 envelope. */
export function envelopeManifestHash(bytes: Uint8Array): string {
  const h = manifestHashOfEnvelope(bytes);
  return Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("");
}
