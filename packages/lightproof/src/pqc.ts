import { concatBytes, utf8 } from "./bytes.js";
import { address20 } from "./evm.js";

/** The module store of the post-quantum key registry. */
export const PQC_STORE = "pqc";

/** `"pqc/kem/" ‖ address20`: the ML-KEM key an account registered. The layout is the chain's, found by probing. */
export function pqcKemKey(address: string): Uint8Array {
  return concatBytes(utf8("pqc/kem/"), address20(address));
}

/**
 * `"pqc/accounts/" ‖ bech32 address`: the ML-DSA key an account registered. Unlike the KEM store, this one is keyed by
 * the account's bech32 string ("qor1..."), found by probing the chain. Pass either that string or the 0x hex address.
 */
export function pqcAccountKey(address: string): Uint8Array {
  const bech = address.startsWith("qor1") ? address : bech32Encode("qor", address20(address));
  return concatBytes(utf8("pqc/accounts/"), utf8(bech));
}

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; ++i) if ((top >>> i) & 1) chk ^= GEN[i] as number;
  }
  return chk >>> 0;
}

/** Bech32 (BIP-173) of a byte string: a checksum code, no hash involved. */
export function bech32Encode(hrp: string, data: Uint8Array): string {
  const five: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const b of data) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      five.push((acc >>> bits) & 31);
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) five.push((acc << (5 - bits)) & 31);
  const expand = [
    ...[...hrp].map((c) => c.charCodeAt(0) >>> 5),
    0,
    ...[...hrp].map((c) => c.charCodeAt(0) & 31),
  ];
  const mod = polymod([...expand, ...five, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = [0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...five, ...checksum].map((v) => CHARSET[v]).join("")}`;
}

export interface PqcEntry {
  address: string;
  algorithmId: number;
  publicKey: Uint8Array;
  registeredHeight: number | null;
  raw: Record<string, unknown>;
}

/** Read the JSON the chain stores for a registry entry. Everything it says is only as good as the proof under it. */
export function parsePqcEntry(value: Uint8Array): PqcEntry {
  const text = new TextDecoder().decode(value);
  const raw = JSON.parse(text) as Record<string, unknown>;
  const pk = raw["public_key"];
  if (typeof pk !== "string") throw new Error("registry entry without a public_key");
  const bin = atob(pk);
  const publicKey = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  const heightRaw = raw["registered_height"] ?? raw["created_at_height"];
  return {
    address: String(raw["address"] ?? ""),
    algorithmId: Number(raw["algorithm_id"] ?? 0),
    publicKey,
    registeredHeight: heightRaw === undefined ? null : Number(heightRaw),
    raw,
  };
}
