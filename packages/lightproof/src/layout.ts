/**
 * The storage layout of LiroRooms, as the views read it. The base slots are part of the contract's public interface
 * and pinned by its tests, so a verified read of these slots IS a verified read of the views.
 *
 * Every function takes a `SlotReader`, so the same code runs over a light-client reader (each word checked against an
 * app hash) or over a table of recorded values.
 */
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, fromHex, word } from "./bytes.js";
import type { SlotReader } from "./reader.js";

/** Base slots (SPEC: storage is a public interface). */
export const SLOT = {
  s1: 0n,
  head: 1n,
  delayOf: 2n,
  adminNext: 3n,
  migrate: 4n,
  roles: 5n,
  pending: 6n,
  hist: 7n,
  docMeta: 8n,
  histTime: 9n,
  docAt: 10n,
  revokedAt: 11n,
  memberRoot: 12n,
  attested: 13n,
  roleNonce: 14n,
  pendingSince: 15n,
} as const;

export const FLAG_MIGRATED = 1n << 14n;
export const FLAG_PAUSED = 1n << 15n;
const ST_ACTIVE = 1;

const MASK64 = (1n << 64n) - 1n;
const MASK160 = (1n << 160n) - 1n;

/** The slot of `mapping[key]` whose own slot is `base` (a 32-byte word): keccak256(key32 ‖ base). */
export function mapSlot(key: Uint8Array, base: Uint8Array): Uint8Array {
  if (key.length > 32) throw new RangeError("a mapping key is at most 32 bytes");
  const padded = concatBytes(new Uint8Array(32 - key.length), key);
  return keccak_256(concatBytes(padded, base));
}

function slotWord(n: bigint): Uint8Array {
  return word(n);
}

function plus(slot: Uint8Array, n: bigint): Uint8Array {
  return word((BigInt(`0x${bytesToHex(slot)}`) + n) % (1n << 256n));
}

const bytes32 = (hex: string): Uint8Array => {
  const b = fromHex(hex);
  if (b.length !== 32) throw new RangeError("expected 32 bytes");
  return b;
};
const addrKey = (hex: string): Uint8Array => {
  const b = fromHex(hex);
  if (b.length !== 20) throw new RangeError("expected 20 bytes");
  return b;
};
const uintKey = (n: bigint): Uint8Array => word(n);

const hex32 = (n: bigint): string => `0x${n.toString(16).padStart(64, "0")}`;
const hexAddr = (n: bigint): string => `0x${(n & MASK160).toString(16).padStart(40, "0")}`;

function safe(n: bigint): number {
  if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError("value does not fit a number");
  return Number(n);
}

// ---------------------------------------------------------------- slots

const roomSlot = (roomId: string, base: bigint): Uint8Array =>
  mapSlot(bytes32(roomId), slotWord(base));
const docSlot = (roomId: string, docId: string, base: bigint): Uint8Array =>
  mapSlot(bytes32(docId), roomSlot(roomId, base));

/** Slot of the room word `s1[roomId]` (admin, flags, docCount, logSeq). */
export const roomWordSlot = (roomId: string): Uint8Array => roomSlot(roomId, SLOT.s1);
export const docMetaSlot = (roomId: string, docId: string): Uint8Array =>
  docSlot(roomId, docId, SLOT.docMeta);
export const histSlot = (roomId: string, docId: string, epoch: bigint): Uint8Array =>
  mapSlot(uintKey(epoch), docSlot(roomId, docId, SLOT.hist));
export const histTimeSlot = (roomId: string, docId: string, pair: bigint): Uint8Array =>
  mapSlot(uintKey(pair), docSlot(roomId, docId, SLOT.histTime));
export const docAtSlot = (roomId: string, index: bigint): Uint8Array =>
  mapSlot(uintKey(index), roomSlot(roomId, SLOT.docAt));
export const roleSlot = (roomId: string, account: string): Uint8Array =>
  mapSlot(addrKey(account), roomSlot(roomId, SLOT.roles));
export const revokedAtSlot = (roomId: string, docId: string, leaf: string): Uint8Array =>
  mapSlot(bytes32(leaf), docSlot(roomId, docId, SLOT.revokedAt));

// ---------------------------------------------------------------- views

export interface RoomInfo {
  admin: string;
  delay: number;
  flags: number;
  docCount: number;
  logSeq: number;
  migratedTo: string;
  migratedRoomId: string;
}

/** `getRoom` (plus the document count and log sequence that share the room word). Null for an unknown room. */
export async function getRoom(read: SlotReader, roomId: string): Promise<RoomInfo | null> {
  // independent words are asked for together: a batching reader turns them into one request
  const [w, delayWord] = await Promise.all([
    read(roomWordSlot(roomId)),
    read(roomSlot(roomId, SLOT.delayOf)),
  ]);
  const admin = w & MASK160;
  if (admin === 0n) return null;
  const flags = (w >> 160n) & 0xffffn;
  const delay = delayWord & MASK64;
  let migratedTo = hexAddr(0n);
  let migratedRoomId = hex32(0n);
  if (flags & FLAG_MIGRATED) {
    const base = roomSlot(roomId, SLOT.migrate);
    const [to, toRoom] = await Promise.all([read(base), read(plus(base, 1n))]);
    migratedTo = hexAddr(to);
    migratedRoomId = hex32(toRoom);
  }
  return {
    admin: hexAddr(admin),
    delay: safe(delay),
    flags: Number(flags),
    docCount: Number((w >> 176n) & 0xffffffffn),
    logSeq: safe(w >> 208n),
    migratedTo,
    migratedRoomId,
  };
}

export interface RoleInterval {
  mask: number;
  grantedAt: number;
  revokedAt: number;
  compromisedSince: number;
  regranted: boolean;
}

/** `roleIntervalOf` (the role bits are `mask`; `roleOf` is the same read). */
export async function roleInterval(
  read: SlotReader,
  roomId: string,
  account: string,
): Promise<RoleInterval> {
  const r = await read(roleSlot(roomId, account));
  return {
    mask: Number(r & 0xffn),
    grantedAt: safe((r >> 8n) & MASK64),
    revokedAt: safe((r >> 72n) & MASK64),
    compromisedSince: safe((r >> 136n) & MASK64),
    regranted: ((r >> 200n) & 1n) === 1n,
  };
}

export interface DocumentInfo {
  manifestHash: string;
  epoch: number;
  formatVersion: number;
  status: number;
  anchoredAt: number;
  anchoredBlock: number;
  registeredAt: number;
  registeredBlock: number;
}

const ZERO_DOC: DocumentInfo = {
  manifestHash: hex32(0n),
  epoch: 0,
  formatVersion: 0,
  status: 0,
  anchoredAt: 0,
  anchoredBlock: 0,
  registeredAt: 0,
  registeredBlock: 0,
};

/** `getDocument`: all zeros for an unknown document. */
export async function getDocument(
  read: SlotReader,
  roomId: string,
  docId: string,
): Promise<DocumentInfo> {
  // the first-registration time word is read with the meta word: one round for both, one more for the manifest
  const [m, e0] = await Promise.all([
    read(docMetaSlot(roomId, docId)),
    read(histTimeSlot(roomId, docId, 0n)),
  ]);
  if (m === 0n) return { ...ZERO_DOC };
  const epoch = m & MASK64;
  const manifestHash = hex32(await read(histSlot(roomId, docId, epoch)));
  let registeredAt = (m >> 64n) & MASK64;
  let registeredBlock = (m >> 128n) & MASK64;
  if (epoch !== 0n) {
    registeredAt = e0 & MASK64;
    registeredBlock = (e0 >> 64n) & MASK64;
  }
  return {
    manifestHash,
    epoch: safe(epoch),
    formatVersion: Number((m >> 192n) & 0xffn),
    status: Number((m >> 200n) & 0xffn),
    anchoredAt: safe((m >> 64n) & MASK64),
    anchoredBlock: safe((m >> 128n) & MASK64),
    registeredAt: safe(registeredAt),
    registeredBlock: safe(registeredBlock),
  };
}

export interface AnchorInfo {
  manifestHash: string;
  anchoredAt: number;
  anchoredBlock: number;
  status: number;
}

/** `anchorAt`: one epoch of a document's history; zeros for an unknown document or a future epoch. */
export async function anchorAt(
  read: SlotReader,
  roomId: string,
  docId: string,
  epoch: number,
): Promise<AnchorInfo> {
  const zero = { manifestHash: hex32(0n), anchoredAt: 0, anchoredBlock: 0, status: 0 };
  const e = BigInt(epoch);
  const [m, hash, times] = await Promise.all([
    read(docMetaSlot(roomId, docId)),
    read(histSlot(roomId, docId, e)),
    read(histTimeSlot(roomId, docId, e / 2n)),
  ]);
  if (m === 0n) return zero;
  const cur = m & MASK64;
  if (e > cur) return zero;
  const manifestHash = hex32(hash);
  if (e === cur) {
    return {
      manifestHash,
      anchoredAt: safe((m >> 64n) & MASK64),
      anchoredBlock: safe((m >> 128n) & MASK64),
      status: Number((m >> 200n) & 0xffn),
    };
  }
  const entry = times >> ((e % 2n) * 128n);
  return {
    manifestHash,
    anchoredAt: safe(entry & MASK64),
    anchoredBlock: safe((entry >> 64n) & MASK64),
    status: ST_ACTIVE,
  };
}

/** The id of the document registered at `index` in the room (`docsPage` reads these in order). */
export async function docIdAt(read: SlotReader, roomId: string, index: number): Promise<string> {
  return hex32(await read(docAtSlot(roomId, BigInt(index))));
}

/** `isRevoked` for one leaf: the time it was revoked for the document, or 0. */
export async function revokedAt(
  read: SlotReader,
  roomId: string,
  docId: string,
  leaf: string,
): Promise<number> {
  return safe((await read(revokedAtSlot(roomId, docId, leaf))) & MASK64);
}

/** `logHeadOf`: the head of the room's event log and how many events it folds. */
export async function logHeadOf(
  read: SlotReader,
  roomId: string,
): Promise<{ head: string; seq: number }> {
  const [w, head] = await Promise.all([
    read(roomWordSlot(roomId)),
    read(roomSlot(roomId, SLOT.head)),
  ]);
  return { head: hex32(head), seq: safe(w >> 208n) };
}

/**
 * LiroKeyStatus: `watermark[account]` is a uint64 in its own slot at base slot 0. `cardsNotBefore` is the time before
 * which the account's cards are void (raise-only), 0 when it never raised it.
 */
export const KEYSTATUS_SLOT = { watermark: 0n } as const;

export const watermarkSlot = (account: string): Uint8Array =>
  mapSlot(addrKey(account), slotWord(KEYSTATUS_SLOT.watermark));

export async function cardsNotBefore(read: SlotReader, account: string): Promise<number> {
  return safe((await read(watermarkSlot(account))) & MASK64);
}
