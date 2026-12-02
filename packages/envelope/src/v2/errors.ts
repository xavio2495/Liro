// Stable error codes of the v2 format (SPEC-ENVELOPE-V2 §14). A caller never learns more than the code and, for a
// chunk, its index: a wrong password and a wrong link key are the same code (no oracle).
export const V2_ERROR_CODES = [
  "UNSUPPORTED_FORMAT",
  "MALFORMED",
  "NON_CANONICAL",
  "TOO_LARGE",
  "CONTEXT_MISMATCH",
  "DOC_ID_MISMATCH",
  "ANCHOR_MISMATCH",
  "FORMAT_VERSION_MISMATCH",
  "SIGNATURE_INVALID",
  "KEY_COMMITMENT_MISMATCH",
  "CHUNK_AUTH_FAILED",
  "CHUNK_ROOT_MISMATCH",
  "TRUNCATED",
  "PADDING_NOT_ZERO",
  "MEMBER_BINDING_FAILED",
  "LEAF_NOT_IN_ROOT",
  "CARD_INVALID",
  "LINK_PARAMS_REJECTED",
  "BAD_PASSWORD",
  "VERIFY_FAILED",
  "INTERNAL_ERROR",
] as const;

export type V2ErrorCode = (typeof V2_ERROR_CODES)[number];

export class V2Error extends Error {
  constructor(
    readonly code: V2ErrorCode,
    message: string,
    readonly detail?: { chunk?: number; failed?: string[] },
  ) {
    super(message);
    this.name = "V2Error";
  }
}

export const isV2Error = (e: unknown): e is V2Error => e instanceof V2Error;
