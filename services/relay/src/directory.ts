// The opt-in card directory (SPEC-SERVICES §3.2). Publishing a card is the opt-in: the person's own signed card (and, if they
// want, their device list and rotation certificates) is stored under their address, and anyone may read it. The directory is
// untrusted: the page and the signer judge every card again, so a directory that lies or withholds costs availability only.
// What it checks before storing: the card is in its one canonical form, belongs to the address it is filed under, is for
// this chain, is not expired, is signed by the account's ML-DSA key as registered on chain, and is newer than the one held.
import { fromBech32 } from "@cosmjs/encoding";
import { mldsaKeyFingerprint, v2 } from "@liro/envelope";
import { ApiError, type ClientId, type Clock, Windows } from "@liro/service-kit";
import type { RelayStore } from "./store.js";

export const MAX_DIRECTORY_BYTES = 64 * 1024;
const MAX_CERTS = 8;
/** Clock skew allowed between a card's issue time and now (the envelope package's own value). */
const CARD_SKEW = 300n;

/** The ML-DSA public key registered on chain for an account, or null. */
export interface AccountKeys {
  accountKey(account: string): Promise<Uint8Array | null>;
}

export interface DirectoryEntry {
  cardV2: string;
  deviceList?: string;
  rotationCerts?: string[];
  updatedAt: number;
}

export interface DirectoryOptions {
  store: RelayStore;
  /** Absent: publishing is refused (503), because a card cannot be checked against the chain. Reading still works. */
  keys?: AccountKeys;
  clock: Clock;
  /** The chain id a card must be for. */
  chainId: string;
  maxEntries: number;
  putsPerHour: number;
  aggregateMultiplier: number;
  getsPerHour: number;
  /** New entries per client per hour (the aggregate gets the usual multiple). */
  newEntriesPerHour: number;
}

const B64URL = /^[A-Za-z0-9_-]*$/;
const bad = (m: string) => new ApiError("BAD_REQUEST", m);

function decode(v: unknown, what: string, max: number): Uint8Array {
  if (typeof v !== "string" || !B64URL.test(v)) throw bad(`${what} must be base64url`);
  const b = new Uint8Array(Buffer.from(v, "base64url"));
  if (b.length === 0 || b.length > max) throw bad(`${what} is empty or too large`);
  // base64url has one spelling per value: refuse a different one so two clients cannot disagree on a hash
  if (Buffer.from(b).toString("base64url") !== v) throw bad(`${what} is not canonical base64url`);
  return b;
}

/** A qor1 address with a valid checksum and a 20-byte account, in the lowercase form. */
export function assertAddress(addr: string): string {
  try {
    const d = fromBech32(addr, 90);
    if (d.prefix === "qor" && d.data.length === 20 && addr === addr.toLowerCase()) return addr;
  } catch {
    /* fall through */
  }
  throw bad("not a valid qor1 address");
}

export class Directory {
  private readonly w = new Windows();

  constructor(private readonly o: DirectoryOptions) {}

  private limit(key: string, aggregate: string, max: number): void {
    const now = this.o.clock.now();
    for (const [k, m] of [
      [`${key}`, max],
      [`${aggregate}`, max * this.o.aggregateMultiplier],
    ] as const) {
      const wait = this.w.wait(k, 1, 3600, m, now);
      if (wait > 0) throw new ApiError("RATE_LIMITED", "too many requests, slow down", wait);
    }
    this.w.add(key, 1, 3600, now);
    this.w.add(aggregate, 1, 3600, now);
  }

  get(addr: string, client: ClientId): DirectoryEntry {
    assertAddress(addr);
    this.limit(`dg:${client.key}`, `dga:${client.aggregate}`, this.o.getsPerHour);
    const row = this.o.store.directoryGet(addr);
    if (!row || row.expiresAt <= this.o.clock.now()) {
      throw new ApiError("NOT_FOUND", "no card is published for that address");
    }
    return {
      cardV2: row.card,
      ...(row.deviceList ? { deviceList: row.deviceList } : {}),
      ...(row.rotationCerts.length > 0 ? { rotationCerts: row.rotationCerts } : {}),
      updatedAt: row.updatedAt,
    };
  }

  async put(
    addr: string,
    body: unknown,
    client: ClientId,
  ): Promise<{ stored: boolean; updatedAt: number }> {
    assertAddress(addr);
    if (!this.o.keys) {
      throw new ApiError(
        "UNAVAILABLE",
        "this relay cannot check cards against the chain, so it does not publish them",
      );
    }
    this.limit(`dp:${client.key}`, `dpa:${client.aggregate}`, this.o.putsPerHour);
    if (typeof body !== "object" || body === null || Array.isArray(body))
      throw bad("request must be an object");
    const o = body as Record<string, unknown>;
    for (const k of Object.keys(o)) {
      if (k !== "cardV2" && k !== "deviceList" && k !== "rotationCerts")
        throw bad(`unknown field "${k}"`);
    }
    const cardBytes = decode(o.cardV2, "cardV2", MAX_DIRECTORY_BYTES);
    const listBytes =
      o.deviceList === undefined ? null : decode(o.deviceList, "deviceList", MAX_DIRECTORY_BYTES);
    const certBytes: Uint8Array[] = [];
    if (o.rotationCerts !== undefined) {
      if (!Array.isArray(o.rotationCerts) || o.rotationCerts.length > MAX_CERTS) {
        throw bad(`rotationCerts is a list of at most ${MAX_CERTS}`);
      }
      for (const c of o.rotationCerts)
        certBytes.push(decode(c, "a rotation certificate", MAX_DIRECTORY_BYTES));
    }
    const total =
      cardBytes.length + (listBytes?.length ?? 0) + certBytes.reduce((n, c) => n + c.length, 0);
    if (total > MAX_DIRECTORY_BYTES)
      throw new ApiError("TOO_LARGE", "the entry is larger than 64 KiB");

    let card: v2.CardV2;
    let list: v2.DeviceList | null = null;
    const certs: { bytes: Uint8Array; cert: v2.RotationCert }[] = [];
    try {
      card = v2.decodeCardV2(cardBytes);
      if (listBytes) list = v2.decodeDeviceList(listBytes);
      for (const c of certBytes) certs.push({ bytes: c, cert: v2.decodeRotationCert(c) });
    } catch {
      throw bad("a card, device list or certificate is not in its canonical form");
    }
    if (card.account !== addr) throw bad("the card belongs to another address");
    if (card.chainId !== this.o.chainId) throw bad("the card is for another chain");
    const now = BigInt(this.o.clock.now());
    if (card.expiresAt <= now) throw bad("the card has expired");
    if (card.issuedAt > now + CARD_SKEW) throw bad("the card is from the future");

    let key: Uint8Array | null;
    try {
      key = await this.o.keys.accountKey(addr);
    } catch {
      throw new ApiError("UNAVAILABLE", "the chain cannot be read right now", 30);
    }
    if (!key) throw new ApiError("FORBIDDEN", "that account has no registered key");
    if (!v2.verifyCardV2Signature(key, card))
      throw new ApiError("FORBIDDEN", "the card's signature does not verify");
    // The device list and the certificates are public too, so each is checked here: a list for another account or signed
    // by another key must never be filed under this address.
    if (list && (list.account !== addr || !v2.verifyDeviceListSignature(key, list))) {
      throw new ApiError("FORBIDDEN", "the device list is not signed by this account's key");
    }
    for (const { cert } of certs) {
      if (cert.account !== addr || !v2.verifyRotationCert(cert)) {
        throw new ApiError("FORBIDDEN", "a rotation certificate is not this account's");
      }
    }

    const have = this.o.store.directoryGet(addr);
    let keepCard = false;
    let outList: string | null = listBytes ? Buffer.from(listBytes).toString("base64url") : null;
    let outCerts = certs.map((c) => Buffer.from(c.bytes).toString("base64url"));
    if (have) {
      const heldBytes = new Uint8Array(Buffer.from(have.card, "base64url"));
      const held = v2.decodeCardV2(heldBytes);
      if (held.seq > card.seq || (held.seq === card.seq && held.issuedAt > card.issuedAt)) {
        throw new ApiError("CONFLICT", "a newer card is already published");
      }
      keepCard = Buffer.from(heldBytes).equals(Buffer.from(cardBytes));
      // A device list only moves forward, and a publication without one never removes the one that is held.
      if (have.deviceList) {
        const heldList = v2.decodeDeviceList(
          new Uint8Array(Buffer.from(have.deviceList, "base64url")),
        );
        if (list && list.seq < heldList.seq) {
          throw new ApiError("CONFLICT", "a newer device list is already published");
        }
        if (!list) outList = have.deviceList;
      }
      // Certificates are only ever added to, and only the ones that lead to the key registered now count: a certificate
      // with a valid pair of signatures but two keys that have nothing to do with this account would otherwise let anyone
      // fill the list of eight with junk and push the real ones out.
      const heldCerts = have.rotationCerts.map((b) => ({
        b,
        c: v2.decodeRotationCert(new Uint8Array(Buffer.from(b, "base64url"))),
        fresh: false,
      }));
      const all = [
        ...heldCerts,
        ...certs.map((x) => ({
          b: Buffer.from(x.bytes).toString("base64url"),
          c: x.cert,
          fresh: true,
        })),
      ].sort((x, y) =>
        x.c.rotationSeq < y.c.rotationSeq ? 1 : x.c.rotationSeq > y.c.rotationSeq ? -1 : 0,
      );
      outCerts = this.linked(all, key);
    } else {
      if (this.o.store.directoryCount() >= this.o.maxEntries) {
        throw new ApiError("UNAVAILABLE", "the directory is full", 3600);
      }
      // a new entry is the scarce thing: limit how many one network can add per hour
      this.limit(`dn:${client.key}`, `dna:${client.aggregate}`, this.o.newEntriesPerHour);
    }
    if (!have && certs.length > 0) {
      const all = certs.map((x) => ({
        b: Buffer.from(x.bytes).toString("base64url"),
        c: x.cert,
        fresh: true,
      }));
      all.sort((x, y) =>
        x.c.rotationSeq < y.c.rotationSeq ? 1 : x.c.rotationSeq > y.c.rotationSeq ? -1 : 0,
      );
      outCerts = this.linked(all, key);
    }
    const updatedAt = this.o.clock.now();
    this.o.store.directoryPut({
      addr,
      card: keepCard && have ? have.card : Buffer.from(cardBytes).toString("base64url"),
      deviceList: outList,
      rotationCerts: outCerts,
      seq: Number(card.seq),
      updatedAt,
      expiresAt: Number(card.expiresAt),
    });
    return { stored: true, updatedAt };
  }

  /**
   * Walks the certificates newest first, keeping those whose NEW key is the registered one or the old key of a kept
   * certificate. A new certificate that does not lead to the registered key is refused outright; a held one that no longer
   * does is dropped. At most eight remain.
   */
  private linked(
    certs: { b: string; c: v2.RotationCert; fresh: boolean }[],
    registered: Uint8Array,
  ): string[] {
    const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
    const known = new Set([mldsaKeyFingerprint(registered).replace(/^0x/, "").toLowerCase()]);
    const out: string[] = [];
    for (const { b, c, fresh } of certs) {
      if (known.has(hex(c.newKeyFp))) {
        known.add(hex(c.oldKeyFp));
        if (!out.includes(b)) out.push(b);
      } else if (fresh) {
        throw new ApiError(
          "FORBIDDEN",
          "a rotation certificate does not lead to this account's registered key",
        );
      }
    }
    return out.slice(0, MAX_CERTS);
  }

  /** Removes entries whose card has expired. */
  purge(): number {
    return this.o.store.directoryPurge(this.o.clock.now());
  }
}
