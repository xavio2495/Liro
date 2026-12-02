// Format detection across v1 and v2 (SPEC-ENVELOPE-V2 §2). Separate from envelope.ts because the v1 decoder pulls in the
// QoreSeal-dependent code; the pure subpath does not import this file.
import { decodeEnvelope as decodeEnvelopeV1 } from "../encoding.js";
import { decodeEnvelopeV2, type EnvelopeV2 } from "./envelope.js";
import { V2Error } from "./errors.js";
import { MAGIC } from "./manifest.js";
import { MAX_ENVELOPE_BYTES } from "./padding.js";

export type DecodedEnvelope =
  | { version: 2; envelope: EnvelopeV2 }
  | { version: 1; envelope: ReturnType<typeof decodeEnvelopeV1> };

/**
 * Detects the format and decodes. v1 input is accepted only when `allowLegacy` is set (Advanced → Legacy); a version
 * other than 1 or 2, and a v1 input without the flag, are UNSUPPORTED_FORMAT. A v2 verifier never falls back to v1 rules.
 */
export function decodeAnyEnvelope(
  bytes: Uint8Array,
  o: { allowLegacy?: boolean } = {},
): DecodedEnvelope {
  if (bytes.length > MAX_ENVELOPE_BYTES)
    throw new V2Error("TOO_LARGE", "the envelope is larger than allowed");
  const magic = bytes.length >= MAGIC.length && MAGIC.every((x, i) => bytes[i] === x);
  if (!magic) {
    if (!o.allowLegacy) throw new V2Error("UNSUPPORTED_FORMAT", "not a v2 envelope");
    return { version: 1, envelope: decodeEnvelopeV1(bytes) };
  }
  return { version: 2, envelope: decodeEnvelopeV2(bytes) };
}
