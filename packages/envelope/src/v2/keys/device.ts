// Device cards and device lists (SPEC-KEYS §7, K-1/K-2). A device card is signed by the ACCOUNT's ML-DSA key; the
// `sign-manifest` capability needs its own dedicated ML-DSA-87 `manifestKey`, and a device-signed manifest verifies under
// exactly that key (never `mlsSigKey`, which may be Ed25519, and never `receiptKey`). A device list names the cards that are
// current for a window; a verifier needs the list that covers the anchor time.
import { sha256 } from "@noble/hashes/sha2.js";
import { mldsa87 } from "@qorechain/pqc";
import { domain } from "../../domains.js";
import { concat, equalCt } from "../bytes.js";
import { R, W } from "../codec.js";
import { V2Error } from "../errors.js";
import { hashPure } from "../hash.js";

export const CAPS = { chat: 1, receipts: 2, signManifest: 4 } as const;
export const MLDSA87_PK = 2592;
export const MLDSA87_SIG = 4627;
const DAY = 86_400n;
export const MAX_CARD_LIFETIME = 30n * DAY;
export const MAX_SIGN_MANIFEST_LIFETIME = DAY;
export const MAX_LIST_LIFETIME = 30n * DAY;
export const MAX_LIST_SIGN_MANIFEST_LIFETIME = DAY;
export const MAX_LIST_DEVICES = 64;

export interface DeviceCard {
  account: string;
  deviceId: Uint8Array;
  /**
   * 1 = Ed25519, 2 = ML-DSA-87 (the key used for chat signing, never for manifests), 0 = none: a device without the chat
   * capability (a receipts-only vault device) has no chat key, and `mlsSigKey` is then empty. Chat needs a real key.
   */
  sigAlg: 0 | 1 | 2;
  mlsSigKey: Uint8Array;
  receiptKey: Uint8Array;
  /** Empty unless the card has the sign-manifest capability. */
  manifestKey: Uint8Array;
  caps: number;
  issuedAt: bigint;
  expiresAt: bigint;
  seq: bigint;
  displayName: string;
  signature: Uint8Array;
}

const bad = (m: string) => new V2Error("CARD_INVALID", m);
const prefix = (name: "DEVICE_CARD" | "DEVICE_LIST") => new W().str(domain(name)).done();

export function validDisplayName(n: string): boolean {
  if (n !== n.normalize("NFC") || [...n].length > 64) return false;
  if (n !== n.trim()) return false;
  // no control, format, bidi override or surrogate characters
  return !/[\p{Cc}\p{Cf}\p{Cs}]/u.test(n);
}

function body(c: Omit<DeviceCard, "signature">): Uint8Array {
  return new W()
    .str(domain("TAG_DEVICE"))
    .str(c.account)
    .fixed(c.deviceId, 16, "deviceId")
    .u8(c.sigAlg)
    .bytes(c.mlsSigKey)
    .bytes(c.receiptKey)
    .bytes(c.manifestKey)
    .u8(c.caps)
    .u64(c.issuedAt)
    .u64(c.expiresAt)
    .u64(c.seq)
    .str(c.displayName)
    .done();
}

/** Structural and key-separation rules (everything that needs no chain). */
export function validateDeviceCard(c: Omit<DeviceCard, "signature">): void {
  if (c.caps < 1 || c.caps > 7) throw bad("a device card has capabilities 1 to 7");
  if (c.receiptKey.length !== MLDSA87_PK) throw bad("the receipt key must be an ML-DSA-87 key");
  if (c.sigAlg !== 0 && c.sigAlg !== 1 && c.sigAlg !== 2) throw bad("unknown signature algorithm");
  if (c.sigAlg === 0) {
    if (c.mlsSigKey.length !== 0) throw bad("a device with no chat key carries none");
    if ((c.caps & CAPS.chat) !== 0)
      throw bad("a device with the chat capability needs a chat signing key");
  } else if (c.sigAlg === 1 ? c.mlsSigKey.length !== 32 : c.mlsSigKey.length !== MLDSA87_PK)
    throw bad("the chat signing key does not match its algorithm");
  const signs = (c.caps & CAPS.signManifest) !== 0;
  if (signs ? c.manifestKey.length !== MLDSA87_PK : c.manifestKey.length !== 0) {
    throw bad(
      signs
        ? "a sign-manifest card needs a dedicated ML-DSA-87 manifest key"
        : "a card without sign-manifest carries no manifest key",
    );
  }
  if (signs && (equalCt(c.manifestKey, c.receiptKey) || equalCt(c.manifestKey, c.mlsSigKey)))
    throw bad("no key signs two kinds of object: the manifest key must differ from the others");
  if (c.expiresAt < c.issuedAt) throw bad("a card cannot expire before it is issued");
  const life = c.expiresAt - c.issuedAt;
  if (life > MAX_CARD_LIFETIME) throw bad("a device card lasts at most 30 days");
  if (signs && life > MAX_SIGN_MANIFEST_LIFETIME)
    throw bad("a card that can sign manifests lasts at most 24 hours");
  if (!validDisplayName(c.displayName)) throw bad("the display name is not allowed");
}

export function encodeDeviceCard(c: DeviceCard): Uint8Array {
  validateDeviceCard(c);
  return new W().bytes(body(c)).bytes(c.signature).done();
}

export function signDeviceCard(
  accountSecretKey: Uint8Array,
  c: Omit<DeviceCard, "signature">,
): DeviceCard {
  validateDeviceCard(c);
  return {
    ...c,
    signature: mldsa87.sign(accountSecretKey, concat(prefix("DEVICE_CARD"), body(c)), {
      hedged: true,
    }),
  };
}

export function decodeDeviceCard(bytes: Uint8Array): DeviceCard {
  const r = new R(bytes);
  const bodyBytes = r.bytes(16 * 1024);
  const signature = r.bytes(MLDSA87_SIG);
  r.end();
  const b = new R(bodyBytes);
  if (b.str(64) !== domain("TAG_DEVICE")) throw bad("not a device card");
  const c: DeviceCard = {
    account: b.str(64),
    deviceId: b.fixed(16),
    sigAlg: b.u8() as 0 | 1 | 2,
    mlsSigKey: b.bytes(MLDSA87_PK),
    receiptKey: b.bytes(MLDSA87_PK),
    manifestKey: b.bytes(MLDSA87_PK),
    caps: b.u8(),
    issuedAt: b.u64(),
    expiresAt: b.u64(),
    seq: b.u64(),
    displayName: b.str(512),
    signature,
  };
  b.end();
  if (c.sigAlg !== 0 && c.sigAlg !== 1 && c.sigAlg !== 2) throw bad("unknown signature algorithm");
  validateDeviceCard(c);
  if (!equalCt(encodeDeviceCard(c), bytes))
    throw new V2Error("NON_CANONICAL", "the device card is not in its canonical form");
  return c;
}

export const deviceCardHash = (cardBytes: Uint8Array): Uint8Array =>
  hashPure("DEVICE_CARD_HASH", cardBytes);

export function verifyDeviceCardSignature(accountPublicKey: Uint8Array, c: DeviceCard): boolean {
  try {
    return mldsa87.verify(accountPublicKey, concat(prefix("DEVICE_CARD"), body(c)), c.signature);
  } catch {
    return false;
  }
}

/** Whether the card covers an instant: the verifier judges a document at its anchor time, not today. */
export const deviceCardValidAt = (c: DeviceCard, t: bigint): boolean =>
  c.issuedAt <= t && t <= c.expiresAt;

// ---- device list ------------------------------------------------------------------------------------------------
export interface DeviceList {
  account: string;
  seq: bigint;
  issuedAt: bigint;
  validUntil: bigint;
  /** deviceCardHash of every listed card, strictly ascending. */
  cards: Uint8Array[];
  signature: Uint8Array;
}

function listBody(l: Omit<DeviceList, "signature">): Uint8Array {
  const w = new W()
    .str(domain("TAG_DEVLIST"))
    .str(l.account)
    .u64(l.seq)
    .u64(l.issuedAt)
    .u64(l.validUntil)
    .u32(l.cards.length);
  for (const h of l.cards) w.fixed(h, 32, "deviceCardHash");
  return w.done();
}

const cmp32 = (a: Uint8Array, b: Uint8Array) => {
  for (let i = 0; i < 32; i++) if (a[i] !== b[i]) return (a[i] as number) - (b[i] as number);
  return 0;
};

export function validateDeviceList(l: Omit<DeviceList, "signature">): void {
  if (l.cards.length > MAX_LIST_DEVICES) throw bad("a device list has at most 64 devices");
  for (let i = 1; i < l.cards.length; i++)
    if (cmp32(l.cards[i - 1] as Uint8Array, l.cards[i] as Uint8Array) >= 0)
      throw new V2Error("NON_CANONICAL", "device list entries must be strictly ascending");
  if (l.validUntil < l.issuedAt) throw bad("a device list cannot end before it starts");
  if (l.validUntil - l.issuedAt > MAX_LIST_LIFETIME)
    throw bad("a device list lasts at most 30 days");
}

export function signDeviceList(
  accountSecretKey: Uint8Array,
  l: Omit<DeviceList, "signature">,
): DeviceList {
  validateDeviceList(l);
  return {
    ...l,
    signature: mldsa87.sign(accountSecretKey, concat(prefix("DEVICE_LIST"), listBody(l)), {
      hedged: true,
    }),
  };
}

export function encodeDeviceList(l: DeviceList): Uint8Array {
  validateDeviceList(l);
  return new W().bytes(listBody(l)).bytes(l.signature).done();
}

export function decodeDeviceList(bytes: Uint8Array): DeviceList {
  const r = new R(bytes);
  const bodyBytes = r.bytes(64 * 1024);
  const signature = r.bytes(MLDSA87_SIG);
  r.end();
  const b = new R(bodyBytes);
  if (b.str(64) !== domain("TAG_DEVLIST")) throw bad("not a device list");
  const account = b.str(64);
  const seq = b.u64();
  const issuedAt = b.u64();
  const validUntil = b.u64();
  const n = b.count(MAX_LIST_DEVICES, "devices");
  const cards: Uint8Array[] = [];
  for (let i = 0; i < n; i++) cards.push(b.fixed(32));
  b.end();
  const l: DeviceList = { account, seq, issuedAt, validUntil, cards, signature };
  validateDeviceList(l);
  if (!equalCt(encodeDeviceList(l), bytes))
    throw new V2Error("NON_CANONICAL", "the device list is not in its canonical form");
  return l;
}

/**
 * What a list SAYS, as a hash: of the canonical signed body rebuilt from its fields, never of the bytes it arrived in, so
 * neither another encoding nor a fresh (hedged) signature over the same content looks like a different list.
 */
export const deviceListContentHash = (l: DeviceList): Uint8Array => sha256(listBody(l));

export function verifyDeviceListSignature(accountPublicKey: Uint8Array, l: DeviceList): boolean {
  try {
    return mldsa87.verify(
      accountPublicKey,
      concat(prefix("DEVICE_LIST"), listBody(l)),
      l.signature,
    );
  } catch {
    return false;
  }
}

/** Whether the list covers an instant, and names the card. */
export const deviceListCovers = (l: DeviceList, t: bigint, cardHash: Uint8Array): boolean =>
  l.issuedAt <= t && t <= l.validUntil && l.cards.some((h) => equalCt(h, cardHash));
