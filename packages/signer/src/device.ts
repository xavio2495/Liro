import { createHash } from "node:crypto";
import { v2 } from "@liro/envelope";
import { SignerError } from "./config.js";
import type { Identity } from "./keys.js";
import { escapeControl } from "./redact.js";

/**
 * Device cards and device lists (SPEC-KEYS §7): the account's ML-DSA key certifies the keys of the devices that chat for it,
 * and lists which cards are current. The wire formats, signing and per-object limits are the envelope's (`v2.signDeviceCard`,
 * `v2.signDeviceList`); this module adds what only the signer can know: the account is OURS, a card cannot outlive its
 * rules, a list is built from cards the signer can itself verify (so it can apply the 24-hour rule and show what it is
 * signing), and the list sequence number never goes down. The bridge and the CLI both call these.
 */
const DAY = 86_400n;
/** the shortest a card may live: a card that expires before it can be used is a mistake */
export const MIN_DEVICE_CARD_SECONDS = 60n;
export const DEVICE_CARD_DEFAULT_SECONDS = 7n * DAY;
export const DEVICE_LIST_DEFAULT_SECONDS = 7n * DAY;
const SKEW = 300n;

export type Capability = "chat" | "receipts" | "sign-manifest";
const CAP_BIT: Record<Capability, number> = {
  chat: v2.CAPS.chat,
  receipts: v2.CAPS.receipts,
  "sign-manifest": v2.CAPS.signManifest,
};

export interface CertifyDeviceRequest {
  deviceId: Uint8Array;
  /** 0 = no chat key (a device without the chat capability, such as a vault), 1 = Ed25519 (32-byte key), 2 = ML-DSA-87 */
  sigAlg: 0 | 1 | 2;
  mlsSigKey: Uint8Array;
  receiptKey: Uint8Array;
  /** ML-DSA-87; required with `sign-manifest`, absent otherwise */
  manifestKey?: Uint8Array;
  capabilities: Capability[];
  /** unix seconds; default now + 7 days (24 hours when the card can sign manifests) */
  expiresAt?: bigint;
  displayName?: string;
}

export interface CertifiedDevice {
  card: v2.DeviceCard;
  bytes: Uint8Array;
  hash: string;
  /** what the terminal shows before anything is signed, derived from the card, never from page labels */
  summary: string[];
}

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

function capsMask(capabilities: readonly Capability[]): number {
  if (capabilities.length === 0) {
    throw new SignerError("INVALID_ARGUMENT", "a device card needs at least one capability");
  }
  let mask = 0;
  for (const c of capabilities) {
    const bit = CAP_BIT[c];
    if (bit === undefined)
      throw new SignerError("INVALID_ARGUMENT", `unknown capability ${String(c)}`);
    if (mask & bit) throw new SignerError("INVALID_ARGUMENT", `capability ${c} is listed twice`);
    mask |= bit;
  }
  return mask;
}

/**
 * A short, comparable name for a key or a card hash: the first 16 hex characters of SHA-256 in two groups of eight. A
 * device shows the same string for its own keys, so the person can check that the key being certified is the one in
 * their hand and not one a web page substituted under a name they expect.
 */
export function shortFingerprint(bytes: Uint8Array): string {
  const h = createHash("sha256").update(bytes).digest("hex");
  return `${h.slice(0, 8)} ${h.slice(8, 16)}`;
}

/** Terminal lines for a card (SPEC-BRIDGE §4.3): `sign-manifest` is highlighted because it lets the device sign as the account. */
export function describeDeviceCard(c: v2.DeviceCard): string[] {
  const names = (Object.keys(CAP_BIT) as Capability[]).filter((k) => c.caps & CAP_BIT[k]);
  const lines = [
    `account       ${c.account}`,
    `device        ${hex(c.deviceId)}${c.displayName ? ` (${escapeControl(c.displayName)})` : ""}`,
    `can           ${names.join(", ")}`,
    `valid until   ${new Date(Number(c.expiresAt) * 1000).toISOString()}`,
    `chat key      ${c.mlsSigKey.length === 0 ? "none" : shortFingerprint(c.mlsSigKey)}`,
    `receipt key   ${shortFingerprint(c.receiptKey)}`,
  ];
  if (c.manifestKey.length > 0) {
    lines.push(
      `MANIFEST KEY  ${shortFingerprint(c.manifestKey)}  (the key that signs documents as you)`,
    );
  }
  if (c.caps & v2.CAPS.signManifest) {
    lines.push(
      "!! SIGN-MANIFEST: this device will be able to sign documents AS YOU until the card expires",
    );
  }
  return lines;
}

/**
 * What a confirmation shows and what is then signed are the SAME object: `summary` is derived from the exact body that
 * `sign()` signs, and nothing the page sends afterwards can change either.
 */
export interface PreparedDevice {
  summary: string[];
  sign(): CertifiedDevice;
}

export function certifyDevice(
  id: Identity,
  req: CertifyDeviceRequest,
  seq: bigint,
  now: Date = new Date(),
): CertifiedDevice {
  return prepareDevice(id, req, seq, now).sign();
}

export function prepareDevice(
  id: Identity,
  req: CertifyDeviceRequest,
  seq: bigint,
  now: Date = new Date(),
): PreparedDevice {
  if (req.deviceId.length !== 16) {
    throw new SignerError("INVALID_ARGUMENT", "a device id is 16 bytes");
  }
  const caps = capsMask(req.capabilities);
  const signs = (caps & v2.CAPS.signManifest) !== 0;
  const issuedAt = BigInt(Math.floor(now.getTime() / 1000));
  const expiresAt = req.expiresAt ?? issuedAt + (signs ? DAY : DEVICE_CARD_DEFAULT_SECONDS);
  if (expiresAt < issuedAt + MIN_DEVICE_CARD_SECONDS) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "the card would expire within a minute of being issued",
    );
  }
  if (req.displayName !== undefined && !v2.validDisplayName(req.displayName)) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "the display name must be at most 64 characters, NFC, with no control, format or bidi characters and no leading or trailing space",
    );
  }
  // the envelope enforces: key lengths per algorithm, a dedicated ML-DSA manifest key that differs from the other keys,
  // and the 30-day / 24-hour lifetimes; its errors are surfaced as they are
  const body = {
    account: id.address,
    deviceId: new Uint8Array(req.deviceId),
    sigAlg: req.sigAlg,
    mlsSigKey: new Uint8Array(req.mlsSigKey),
    receiptKey: new Uint8Array(req.receiptKey),
    manifestKey: signs ? new Uint8Array(req.manifestKey ?? new Uint8Array(0)) : new Uint8Array(0),
    caps,
    issuedAt,
    expiresAt,
    seq,
    displayName: req.displayName ?? "",
  };
  const doSign = (): v2.DeviceCard => {
    try {
      return v2.signDeviceCard(id.pqc.secretKey, body);
    } catch (err) {
      throw new SignerError(
        "CARD_INVALID",
        err instanceof Error ? err.message : "the device card is not valid",
      );
    }
  };
  doSign(); // every structural rule is checked NOW, before anyone is asked; the signature of this trial is discarded
  return {
    summary: describeDeviceCard({ ...body, signature: new Uint8Array(0) }),
    sign: () => {
      const card = doSign();
      const bytes = v2.encodeDeviceCard(card);
      return {
        card,
        bytes,
        hash: hex(v2.deviceCardHash(bytes)),
        summary: describeDeviceCard(card),
      };
    },
  };
}

export interface SignedDeviceList {
  list: v2.DeviceList;
  bytes: Uint8Array;
  summary: string[];
}

export interface DeviceListRequest {
  /** the encoded device cards to list (NOT just their hashes: the signer must see what it is listing) */
  cards: Uint8Array[];
  /** strictly greater than the last list this keystore signed */
  seq: bigint;
  /** the last list `seq` this keystore signed (`counters.deviceListSeq`) */
  lastSeq: bigint;
  /** seconds the list stays valid; default 7 days (24 hours when any listed device can sign manifests) */
  validForSeconds?: bigint;
}

export interface PreparedDeviceList {
  summary: string[];
  sign(): SignedDeviceList;
}

export function signDeviceListFor(
  id: Identity,
  req: DeviceListRequest,
  now: Date = new Date(),
): SignedDeviceList {
  return prepareDeviceList(id, req, now).sign();
}

export function prepareDeviceList(
  id: Identity,
  req: DeviceListRequest,
  now: Date = new Date(),
): PreparedDeviceList {
  if (req.seq <= req.lastSeq) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `a device list must have a sequence number above ${req.lastSeq}: a lower one would let an old list come back`,
    );
  }
  const t = BigInt(Math.floor(now.getTime() / 1000));
  const seen = new Map<string, v2.DeviceCard>();
  for (const bytes of req.cards) {
    let card: v2.DeviceCard;
    try {
      card = v2.decodeDeviceCard(bytes);
    } catch (err) {
      throw new SignerError(
        "CARD_INVALID",
        `a listed device card does not decode: ${err instanceof Error ? err.message : "invalid"}`,
      );
    }
    if (card.account !== id.address) {
      throw new SignerError(
        "CARD_INVALID",
        `a listed device card belongs to ${card.account}, not to this account`,
      );
    }
    // only cards this account really signed go on its list
    if (!v2.verifyDeviceCardSignature(id.pqc.publicKey, card)) {
      throw new SignerError(
        "CARD_INVALID",
        "a listed device card was not signed by this account's key",
      );
    }
    if (card.expiresAt < t) {
      throw new SignerError("CARD_INVALID", `device ${hex(card.deviceId)} has an expired card`);
    }
    if (card.issuedAt > t + SKEW) {
      throw new SignerError(
        "CARD_INVALID",
        `device ${hex(card.deviceId)} has a card issued in the future`,
      );
    }
    const h = hex(v2.deviceCardHash(bytes));
    if (seen.has(h))
      throw new SignerError("INVALID_ARGUMENT", "the same device card is listed twice");
    // a device has ONE card on the list: an older card (say one that could sign manifests) listed beside its replacement
    // would stay valid, and a list of hashes cannot show that two of them are the same device
    if ([...seen.values()].some((c) => hex(c.deviceId) === hex(card.deviceId))) {
      throw new SignerError(
        "INVALID_ARGUMENT",
        `device ${hex(card.deviceId)} is listed with two cards: list only its current one`,
      );
    }
    seen.set(h, card);
  }
  const anySigns = [...seen.values()].some((c) => (c.caps & v2.CAPS.signManifest) !== 0);
  const life = req.validForSeconds ?? (anySigns ? DAY : DEVICE_LIST_DEFAULT_SECONDS);
  if (life <= 0n)
    throw new SignerError("INVALID_ARGUMENT", "a device list must be valid for some time");
  if (anySigns && life > DAY) {
    throw new SignerError(
      "CARD_INVALID",
      "a list that includes a device able to sign manifests lasts at most 24 hours (a revoked device must not stay listed longer)",
    );
  }
  const hashes = [...seen.keys()].sort(); // lowercase hex sorts like the bytes
  const body = {
    account: id.address,
    seq: req.seq,
    issuedAt: t,
    validUntil: t + life,
    cards: hashes.map((h) => Uint8Array.from(Buffer.from(h, "hex"))),
  };
  const doSign = (): v2.DeviceList => {
    try {
      return v2.signDeviceList(id.pqc.secretKey, body);
    } catch (err) {
      throw new SignerError(
        "CARD_INVALID",
        err instanceof Error ? err.message : "the device list is not valid",
      );
    }
  };
  doSign(); // validated now, before anyone is asked
  const summary = [
    `account       ${id.address}`,
    `list number   ${req.seq}`,
    `valid until   ${new Date(Number(body.validUntil) * 1000).toISOString()}`,
    `devices       ${hashes.length}`,
    ...[...seen.entries()].flatMap(([h, c]) => [
      ...describeDeviceCard(c)
        .slice(1, 3)
        .map((l) => `  ${l}`),
      `  card          ${shortFingerprint(Uint8Array.from(Buffer.from(h, "hex")))}`,
    ]),
  ];
  if (anySigns) {
    summary.push(
      "!! at least one listed device can SIGN DOCUMENTS AS YOU: this list lasts at most 24 hours",
    );
  }
  return {
    summary,
    sign: () => {
      const list = doSign();
      return { list, bytes: v2.encodeDeviceList(list), summary };
    },
  };
}
