import { concatBytes, fromHex, word } from "./bytes.js";

/** The module store the EVM state lives in. */
export const EVM_STORE = "evm";

/** `0x04 ‖ address`: where the EVM store keeps the code hash of an account. */
export function evmCodeHashKey(address: string): Uint8Array {
  return concatBytes(Uint8Array.of(0x04), address20(address));
}

/** `0x02 ‖ address ‖ slot`: where the EVM store keeps one storage word of a contract. */
export function evmStorageKey(address: string, slot: Uint8Array): Uint8Array {
  if (slot.length !== 32) throw new RangeError("a storage slot is 32 bytes");
  return concatBytes(Uint8Array.of(0x02), address20(address), slot);
}

export function address20(address: string): Uint8Array {
  const b = fromHex(address);
  if (b.length !== 20) throw new RangeError("an address is 20 bytes");
  return b;
}

/** A stored value as a 32-byte word (the store may trim leading zeros); an absent slot is zero. */
export function storedWord(value: Uint8Array | null): Uint8Array {
  if (value === null) return new Uint8Array(32);
  if (value.length > 32) throw new RangeError("a storage value is at most 32 bytes");
  return concatBytes(new Uint8Array(32 - value.length), value);
}

export { word };
