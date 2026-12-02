// The primitives the v2 format is built from, each used exactly as SPEC-ENVELOPE-V2 §1.1 says:
//   H(domain, f1…fk)  SHAKE256-32 over str(domain) ‖ bytes(f1) ‖ …  (v1's framing, domain by registered name)
//   KMAC256(K, X, L, S)  NIST SP 800-185, fixed output length in bits, never the XOF mode
//   keccak256         the original Keccak-256 (EVM KECCAK256), for the member tree and the epoch-0 document id
import { keccak_256 } from "@noble/hashes/sha3.js";
import { kmac256 } from "@noble/hashes/sha3-addons.js";
import { type DomainName, domain } from "../domains.js";
import { hash as hashWithDomain } from "../encoding.js";

const te = new TextEncoder();

/** H(domain, fields…) with the domain taken from the registry by name. */
export function h(name: DomainName, ...fields: Uint8Array[]): Uint8Array {
  return hashWithDomain(domain(name), ...fields);
}

/** KMAC256 with output `bytes` long (L = 8·bytes bits) and the registered customisation string `name`. */
export function kmac(
  name: DomainName,
  key: Uint8Array,
  message: Uint8Array,
  bytes: number,
): Uint8Array {
  if (!Number.isInteger(bytes) || bytes < 1) {
    throw new RangeError("KMAC output length must be at least one byte (the XOF mode is not used)");
  }
  return kmac256(key, message, { dkLen: bytes, personalization: te.encode(domain(name)) });
}

export const keccak256 = (data: Uint8Array): Uint8Array => keccak_256(data);

export { concat, equalCt, fromHex, toHex, u8, u32, u64, wipe } from "./bytes.js";
