// The v2 wire form and the decoder dispatch (SPEC-ENVELOPE-V2 §2): "LIRO" ‖ u8(2) ‖ bytes(manifest) ‖ bytes(signature) ‖
// bytes(trailer). A v1 envelope starts with a big-endian manifest length, never with the magic (the magic read as a u32
// is about 1.28 GB, above any allowed envelope), so detection needs no heuristics.
import { decodeEnvelope as decodeEnvelopeV1 } from "../encoding.js";
import { R, W } from "./codec.js";
import { V2Error } from "./errors.js";
import { decodeManifest, FORMAT_VERSION, MAGIC, manifestHashOfBytes } from "./manifest.js";
import { MAX_ENVELOPE_BYTES } from "./padding.js";

export const SIGNATURE_LENGTH = 4627;
export const MAX_TRAILER_ITEMS = 32;
export const MAX_TRAILER_BYTES = 512 * 1024;
export const TRAILER_TYPE = {
  deviceCard: 1,
  deviceList: 2,
  rotationCertificate: 3,
  handover: 4,
} as const;

export interface TrailerItem {
  type: number;
  bytes: Uint8Array;
}

export function encodeTrailer(items: readonly TrailerItem[]): Uint8Array {
  if (items.length > MAX_TRAILER_ITEMS) throw new RangeError("too many trailer items");
  const w = new W().u8(items.length);
  let total = 0;
  const seen = new Set<string>();
  for (const it of items) {
    if (!Object.values(TRAILER_TYPE).includes(it.type as never))
      throw new RangeError("unknown trailer item type");
    const key = `${it.type}:${Array.from(it.bytes).join(",")}`;
    if (seen.has(key)) throw new RangeError("duplicate trailer item");
    seen.add(key);
    total += it.bytes.length;
    w.u8(it.type).bytes(it.bytes);
  }
  if (total > MAX_TRAILER_BYTES) throw new RangeError("the trailer is larger than allowed");
  return w.done();
}

export function decodeTrailer(bytes: Uint8Array): TrailerItem[] {
  const r = new R(bytes);
  const n = r.u8();
  if (n > MAX_TRAILER_ITEMS) throw new V2Error("TOO_LARGE", "too many trailer items");
  const out: TrailerItem[] = [];
  const seen = new Set<string>();
  let total = 0;
  for (let i = 0; i < n; i++) {
    const type = r.u8();
    if (!Object.values(TRAILER_TYPE).includes(type as never))
      throw new V2Error("MALFORMED", "unknown trailer item type");
    const b = r.bytes(MAX_TRAILER_BYTES);
    total += b.length;
    if (total > MAX_TRAILER_BYTES)
      throw new V2Error("TOO_LARGE", "the trailer is larger than allowed");
    const key = `${type}:${Array.from(b).join(",")}`;
    if (seen.has(key)) throw new V2Error("MALFORMED", "duplicate trailer item");
    seen.add(key);
    out.push({ type, bytes: b });
  }
  r.end();
  return out;
}

export interface EnvelopeV2 {
  manifestBytes: Uint8Array;
  signature: Uint8Array;
  trailer: TrailerItem[];
}

export function encodeEnvelopeV2(e: EnvelopeV2): Uint8Array {
  if (e.signature.length !== SIGNATURE_LENGTH)
    throw new RangeError("an ML-DSA-87 signature is 4,627 bytes");
  const body = new W()
    .bytes(e.manifestBytes)
    .bytes(e.signature)
    .bytes(encodeTrailer(e.trailer))
    .done();
  const out = new Uint8Array(MAGIC.length + 1 + body.length);
  out.set(MAGIC);
  out[MAGIC.length] = FORMAT_VERSION;
  out.set(body, MAGIC.length + 1);
  if (out.length > MAX_ENVELOPE_BYTES) throw new RangeError("the envelope is larger than allowed");
  return out;
}

const hasMagic = (b: Uint8Array) => b.length >= MAGIC.length && MAGIC.every((x, i) => b[i] === x);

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
  if (!hasMagic(bytes)) {
    if (!o.allowLegacy) throw new V2Error("UNSUPPORTED_FORMAT", "not a v2 envelope");
    return { version: 1, envelope: decodeEnvelopeV1(bytes) };
  }
  const version = bytes[MAGIC.length];
  if (version !== FORMAT_VERSION)
    throw new V2Error("UNSUPPORTED_FORMAT", "unsupported envelope version");
  const r = new R(bytes.subarray(MAGIC.length + 1));
  const manifestBytes = r.bytes(MAX_ENVELOPE_BYTES);
  const signature = r.bytes(SIGNATURE_LENGTH);
  if (signature.length !== SIGNATURE_LENGTH)
    throw new V2Error("MALFORMED", "the signature has the wrong length");
  const trailer = decodeTrailer(r.bytes(MAX_TRAILER_BYTES + 4096));
  r.end();
  return { version: 2, envelope: { manifestBytes, signature, trailer } };
}

/**
 * The value the gateway compares with the on-chain anchor: decode the framing, require the manifest to be canonical,
 * return its hash. It does NOT verify the signature: callers that need authenticity run the full verifier.
 */
export function manifestHashOfEnvelope(bytes: Uint8Array): Uint8Array {
  const d = decodeAnyEnvelope(bytes);
  if (d.version !== 2) throw new V2Error("UNSUPPORTED_FORMAT", "not a v2 envelope");
  decodeManifest(d.envelope.manifestBytes); // canonical, or a typed error
  return manifestHashOfBytes(d.envelope.manifestBytes);
}
