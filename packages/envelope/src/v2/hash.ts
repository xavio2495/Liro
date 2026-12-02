// H(domain, fields…) with no dependency beyond @noble/hashes: SHAKE256-32 over str(domain) ‖ bytes(f1) ‖ … (v1's framing).
// Byte-identical to the Node-native path in crypto.ts (a test compares them); this one is for the pure subpath.
import { shake256 } from "@noble/hashes/sha3.js";
import { type DomainName, domain } from "../domains.js";
import { concat, u32 } from "./bytes.js";

const te = new TextEncoder();
const framed = (b: Uint8Array) => concat(u32(b.length), b);

export function hashPure(name: DomainName, ...fields: Uint8Array[]): Uint8Array {
  return shake256(concat(framed(te.encode(domain(name))), ...fields.map(framed)), { dkLen: 32 });
}
