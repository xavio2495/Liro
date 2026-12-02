// Member entries (SPEC-ENVELOPE-V2 §7.3): one anonymous hybrid QoreSeal envelope per member, wrapping
// DEK ‖ RK ‖ salt ‖ roomTagKey ‖ expiresAt ‖ cardHash (152 bytes), with the transcript wrapT_i = H(docCtx, address,
// keyHash) as the QoreSeal purpose. Dummy entries come from the SAME seal path as real ones (a real ephemeral X25519
// key, a real ML-KEM ciphertext, a real AEAD ciphertext), with the secrets discarded: a dummy made of random bytes is
// told apart by bit 255 of the X25519 part.
import {
  generateSealKeys,
  isQoreSealError,
  parseEnvelope,
  open as qsOpen,
  seal as qsSeal,
  recipientOf,
  type SealKeyPair,
  type SealRecipient,
} from "@qorechain/qoreseal";
import { concat, h, kmac, toHex, u64 } from "./crypto.js";
import { V2Error } from "./errors.js";

const te = new TextEncoder();

export const ENTRY_PLAINTEXT_LEN = 152;
/** Measured, then frozen: an anonymous hybrid entry for a 152-byte plaintext. */
export const ENTRY_LEN = 1872;

export interface EntryPlaintext {
  dek: Uint8Array;
  rk: Uint8Array;
  salt: Uint8Array;
  roomTagKey: Uint8Array;
  expiresAt: bigint;
  cardHash: Uint8Array;
}

export function encodeEntryPlaintext(p: EntryPlaintext): Uint8Array {
  for (const [name, v, n] of [
    ["dek", p.dek, 32],
    ["rk", p.rk, 32],
    ["salt", p.salt, 16],
    ["roomTagKey", p.roomTagKey, 32],
    ["cardHash", p.cardHash, 32],
  ] as const) {
    if (v.length !== n) throw new RangeError(`${name} must be ${n} bytes`);
  }
  return concat(p.dek, p.rk, p.salt, p.roomTagKey, u64(p.expiresAt), p.cardHash);
}

export function decodeEntryPlaintext(b: Uint8Array): EntryPlaintext {
  if (b.length !== ENTRY_PLAINTEXT_LEN)
    throw new V2Error("MALFORMED", "entry plaintext has the wrong length");
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  return {
    dek: b.slice(0, 32),
    rk: b.slice(32, 64),
    salt: b.slice(64, 80),
    roomTagKey: b.slice(80, 112),
    expiresAt: dv.getBigUint64(112),
    cardHash: b.slice(120, 152),
  };
}

/** keyHash_i = H("liro/v2/member-key", ek, x25519). */
export const memberKeyHash = (
  mlkemPublicKey: Uint8Array,
  x25519PublicKey: Uint8Array,
): Uint8Array => h("MEMBER_KEY", mlkemPublicKey, x25519PublicKey);

/** wrapT_i = H(docCtx, address_i, keyHash_i): both known to the member before decrypting (no circularity). */
export const wrapTranscript = (
  docCtx: Uint8Array,
  address: string,
  keyHash: Uint8Array,
): Uint8Array => h("WRAP", docCtx, te.encode(address), keyHash);

/** The QoreSeal `purpose` for member entry i. */
export const wrapPurpose = (transcript: Uint8Array): string => `liro/v2:${toHex(transcript)}`;

/** tag_i = KMAC256(roomTagKey_i, docNonce ‖ u64(epoch), 128 bits, "liro/v2/tag"): a search hint, never trusted. */
export const entryTag = (roomTagKey: Uint8Array, docNonce: Uint8Array, epoch: bigint): Uint8Array =>
  kmac("TAG", roomTagKey, concat(docNonce, u64(epoch)), 16);

export interface SealEntryInput {
  chainId: string;
  docCtx: Uint8Array;
  address: string;
  recipient: SealRecipient;
  plaintext: EntryPlaintext;
}

export function sealEntry(i: SealEntryInput): Uint8Array {
  if (!i.recipient.x25519PublicKey)
    throw new V2Error(
      "CARD_INVALID",
      "the recipient has no X25519 key (the hybrid mode needs one)",
    );
  const keyHash = memberKeyHash(i.recipient.mlkemPublicKey, i.recipient.x25519PublicKey);
  const entry = qsSeal({
    chainId: i.chainId,
    purpose: wrapPurpose(wrapTranscript(i.docCtx, i.address, keyHash)),
    recipients: [i.recipient],
    plaintext: encodeEntryPlaintext(i.plaintext),
    anonymous: true,
  });
  if (entry.length !== ENTRY_LEN)
    throw new V2Error("INTERNAL_ERROR", `an entry is ${entry.length} bytes, expected ${ENTRY_LEN}`);
  return entry;
}

/** The structure every v2 entry must have; the public verifier runs this on every entry and every dummy. */
export function validateEntry(entry: Uint8Array): void {
  if (entry.length !== ENTRY_LEN) throw new V2Error("MALFORMED", "an entry has the wrong length");
  let p: ReturnType<typeof parseEnvelope>;
  try {
    p = parseEnvelope(entry);
  } catch {
    throw new V2Error("MALFORMED", "an entry is not a QoreSeal envelope");
  }
  if (p.mode !== "hybrid")
    throw new V2Error("MALFORMED", "an entry is not hybrid (ML-KEM + X25519)");
  if (!p.anonymous) throw new V2Error("MALFORMED", "an entry must be anonymous (zero hint)");
  if (p.entries.length !== 1)
    throw new V2Error("MALFORMED", "an entry wraps to exactly one recipient");
  const e = p.entries[0];
  if (!e?.x25519Ciphertext || e.x25519Ciphertext.length !== 32)
    throw new V2Error("MALFORMED", "an entry has no X25519 part");
  if (!e.hint.every((b) => b === 0))
    throw new V2Error("MALFORMED", "an anonymous entry has a non-zero hint");
  if (p.ciphertext.length !== ENTRY_PLAINTEXT_LEN + 16)
    throw new V2Error("MALFORMED", "an entry wraps the wrong amount of data");
}

export interface OpenEntryInput {
  chainId: string;
  docCtx: Uint8Array;
  address: string;
  keys: SealKeyPair;
  entry: Uint8Array;
}

/** Opens one entry with one key generation, or returns null when it is not for this key (implicit rejection, no oracle). */
export function openEntry(i: OpenEntryInput): EntryPlaintext | null {
  const keyHash = memberKeyHash(i.keys.mlkemPublicKey, i.keys.x25519PublicKey);
  try {
    const pt = qsOpen({
      chainId: i.chainId,
      purpose: wrapPurpose(wrapTranscript(i.docCtx, i.address, keyHash)),
      envelope: i.entry,
      keys: i.keys,
    });
    return decodeEntryPlaintext(pt);
  } catch (e) {
    // Only "this entry is not for this key" is a normal answer. A malformed envelope or a bad argument is a bug or an
    // attack and must not look like "not mine".
    if (isQoreSealError(e, "DECRYPTION_FAILED") || isQoreSealError(e, "NOT_A_RECIPIENT"))
      return null;
    if (isQoreSealError(e, "MALFORMED_ENVELOPE"))
      throw new V2Error("MALFORMED", "an entry is not a QoreSeal envelope");
    throw e;
  }
}

/**
 * Opens whichever entry is for this member (§7.3 open algorithm): for each held key generation, active first, try the
 * entry whose tag matches, then all entries; the first success wins. `retiredCap` bounds only the exhaustive fallback.
 */
export function findMyEntry(args: {
  chainId: string;
  docCtx: Uint8Array;
  address: string;
  /** Active generation first. */
  generations: readonly SealKeyPair[];
  entries: readonly Uint8Array[];
  /** tag per entry, same order; tags for first-contact members and dummies are random. */
  tags: readonly Uint8Array[];
  /** This member's tag for the document, if they have a roomTagKey. */
  myTag?: Uint8Array;
  retiredCap?: number;
}): { index: number; plaintext: EntryPlaintext; generation: number } | null {
  const cap = 1 + (args.retiredCap ?? 4);
  const tagged = args.myTag
    ? args.tags.findIndex(
        (t) => t.length === args.myTag?.length && t.every((b, k) => b === args.myTag?.[k]),
      )
    : -1;
  if (tagged >= 0) {
    for (let g = 0; g < args.generations.length; g++) {
      const pt = openEntry({
        ...args,
        keys: args.generations[g] as SealKeyPair,
        entry: args.entries[tagged] as Uint8Array,
      });
      if (pt) return { index: tagged, plaintext: pt, generation: g };
    }
  }
  for (let g = 0; g < Math.min(cap, args.generations.length); g++) {
    for (let k = 0; k < args.entries.length; k++) {
      if (k === tagged) continue;
      const pt = openEntry({
        ...args,
        keys: args.generations[g] as SealKeyPair,
        entry: args.entries[k] as Uint8Array,
      });
      if (pt) return { index: k, plaintext: pt, generation: g };
    }
  }
  return null;
}

/**
 * A dummy entry from the real seal path to a throwaway recipient, with every secret discarded. Pass a shared
 * `throwaway` recipient to avoid a key generation per dummy; the entries stay indistinguishable (fresh ephemeral keys).
 */
export function dummyEntry(
  chainId: string,
  throwaway: SealRecipient = recipientOf(generateSealKeys()),
): Uint8Array {
  const junk = crypto.getRandomValues(new Uint8Array(ENTRY_PLAINTEXT_LEN));
  const purpose = wrapPurpose(crypto.getRandomValues(new Uint8Array(32)));
  const entry = qsSeal({
    chainId,
    purpose,
    recipients: [throwaway],
    plaintext: junk,
    anonymous: true,
  });
  if (entry.length !== ENTRY_LEN)
    throw new V2Error("INTERNAL_ERROR", "a dummy entry has the wrong length");
  return entry;
}

/** 16 uniformly random bytes: the tag of a first-contact member and of every dummy (never zeros). */
export const randomTag = (): Uint8Array => crypto.getRandomValues(new Uint8Array(16));
