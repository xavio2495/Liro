import { SignerError } from "./config.js";

/** LiroRooms room flag: `attestAccess` is enabled for the room (a public roster). Off by default (a hidden roster). */
export const PUBLIC_ATTESTATION = 2;

/** The sentence a confirmation prompt for `attestAccess` must carry, word for word. */
export const ATTEST_WARNING = "this publishes your address as having opened this document";

export interface AttestRequest {
  /** the room's flags as read from the chain */
  roomFlags: number;
  /** the person passed the explicit override (`--publish-attestation`) */
  override: boolean;
  /** the text the person will be asked to confirm */
  promptLines: readonly string[];
}

/**
 * The gate any `attestAccess` call must pass before it is signed or sent. `attestAccess` writes the caller's own address
 * on chain next to the document, so it is never the default way to show that a document was opened: the receipt path
 * (sign-receipt, batched by the sponsor) is. Refused, always, for a room that has not turned public attestation on (the
 * contract would refuse it too). Refused in a room that has, unless the person passed the override AND the confirmation
 * says in plain words what is published. Nothing in this package builds an `attestAccess` call yet; whoever adds one has
 * to call this first (a test fails if a second place starts to mention it).
 */
export function assertAttestAllowed(r: AttestRequest): void {
  if ((r.roomFlags & PUBLIC_ATTESTATION) === 0) {
    throw new SignerError(
      "ATTEST_HIDDEN_ROSTER",
      "this room keeps its roster hidden, so access is not attested on chain. Prove an open with a receipt instead (sign-receipt).",
    );
  }
  if (!r.override) {
    throw new SignerError(
      "ATTEST_NEEDS_OVERRIDE",
      `attestAccess ${ATTEST_WARNING}. A receipt does not. Pass --publish-attestation only if you want that.`,
    );
  }
  if (!r.promptLines.some((l) => l.includes(ATTEST_WARNING))) {
    throw new SignerError(
      "ATTEST_PROMPT_INCOMPLETE",
      "the confirmation does not say what is published: refusing to sign",
    );
  }
}
