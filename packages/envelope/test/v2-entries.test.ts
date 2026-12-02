import { generateSealKeys, parseEnvelope, recipientOf } from "@qorechain/qoreseal";
import { describe, expect, it } from "vitest";
import { equalCt, toHex } from "../src/v2/crypto.js";
import {
  decodeEntryPlaintext,
  dummyEntry,
  ENTRY_LEN,
  ENTRY_PLAINTEXT_LEN,
  encodeEntryPlaintext,
  entryTag,
  findMyEntry,
  memberKeyHash,
  openEntry,
  randomTag,
  sealEntry,
  validateEntry,
  wrapPurpose,
  wrapTranscript,
} from "../src/v2/entries.js";
import { isV2Error } from "../src/v2/errors.js";
import { assertIndistinguishable } from "./support/distinguisher.js";

const CHAIN = "qorechain-diana";
const docCtx = new Uint8Array(32).fill(5);
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const plain = () => ({
  dek: rnd(32),
  rk: rnd(32),
  salt: rnd(16),
  roomTagKey: rnd(32),
  expiresAt: 1_800_000_000n,
  cardHash: rnd(32),
});
const code = (f: () => unknown) => {
  try {
    f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};

describe("member entries", () => {
  const keys = generateSealKeys();
  const recipient = recipientOf(keys);

  it("the plaintext is 152 bytes and round-trips through the encoder", () => {
    const p = plain();
    const b = encodeEntryPlaintext(p);
    expect(b.length).toBe(ENTRY_PLAINTEXT_LEN);
    const back = decodeEntryPlaintext(b);
    expect(toHex(back.dek)).toBe(toHex(p.dek));
    expect(toHex(back.rk)).toBe(toHex(p.rk));
    expect(toHex(back.salt)).toBe(toHex(p.salt));
    expect(back.expiresAt).toBe(p.expiresAt);
    expect(toHex(back.cardHash)).toBe(toHex(p.cardHash));
  });

  it("seals to exactly ENTRY_LEN (1,872), anonymous, hybrid, zero hint, one recipient", () => {
    const e = sealEntry({
      chainId: CHAIN,
      docCtx,
      address: "qor1alice",
      recipient,
      plaintext: plain(),
    });
    expect(e.length).toBe(ENTRY_LEN);
    expect(ENTRY_LEN).toBe(1872);
    expect(() => validateEntry(e)).not.toThrow();
    const p = parseEnvelope(e);
    expect(p.anonymous).toBe(true);
    expect(p.entries[0]?.hint.every((b) => b === 0)).toBe(true);
  });

  it("the member opens it with their own address; another address, context or chain gets nothing", () => {
    const p = plain();
    const e = sealEntry({ chainId: CHAIN, docCtx, address: "qor1alice", recipient, plaintext: p });
    const ok = openEntry({ chainId: CHAIN, docCtx, address: "qor1alice", keys, entry: e });
    expect(ok && toHex(ok.dek)).toBe(toHex(p.dek));
    expect(openEntry({ chainId: CHAIN, docCtx, address: "qor1bob", keys, entry: e })).toBeNull();
    expect(
      openEntry({
        chainId: CHAIN,
        docCtx: new Uint8Array(32).fill(6),
        address: "qor1alice",
        keys,
        entry: e,
      }),
    ).toBeNull();
    expect(
      openEntry({ chainId: "qorechain-vladi", docCtx, address: "qor1alice", keys, entry: e }),
    ).toBeNull();
    expect(
      openEntry({
        chainId: CHAIN,
        docCtx,
        address: "qor1alice",
        keys: generateSealKeys(),
        entry: e,
      }),
    ).toBeNull();
  });

  it('a malformed entry is an error, not "not for me"; a bad key argument is rethrown', () => {
    expect(() =>
      openEntry({ chainId: CHAIN, docCtx, address: "a", keys, entry: new Uint8Array(50) }),
    ).toThrow(/not a QoreSeal envelope/);
    const e = sealEntry({ chainId: CHAIN, docCtx, address: "a", recipient, plaintext: plain() });
    expect(() =>
      openEntry({ chainId: CHAIN, docCtx, address: "a", keys: {} as typeof keys, entry: e }),
    ).toThrow();
  });

  it("two seals of the same plaintext differ (fresh ephemeral keys)", () => {
    const p = plain();
    const a = sealEntry({ chainId: CHAIN, docCtx, address: "a", recipient, plaintext: p });
    const b = sealEntry({ chainId: CHAIN, docCtx, address: "a", recipient, plaintext: p });
    expect(toHex(a)).not.toBe(toHex(b));
  });

  it("wrapT depends on the document context, the address and the key hash", () => {
    const kh = memberKeyHash(keys.mlkemPublicKey, keys.x25519PublicKey);
    const t = toHex(wrapTranscript(docCtx, "qor1a", kh));
    expect(toHex(wrapTranscript(new Uint8Array(32), "qor1a", kh))).not.toBe(t);
    expect(toHex(wrapTranscript(docCtx, "qor1b", kh))).not.toBe(t);
    expect(toHex(wrapTranscript(docCtx, "qor1a", new Uint8Array(32)))).not.toBe(t);
    expect(wrapPurpose(wrapTranscript(docCtx, "qor1a", kh))).toMatch(/^liro\/v2:[0-9a-f]{64}$/);
  });

  it("refuses a recipient without an X25519 key, and a malformed entry", () => {
    expect(
      code(() =>
        sealEntry({
          chainId: CHAIN,
          docCtx,
          address: "a",
          recipient: { mlkemPublicKey: keys.mlkemPublicKey },
          plaintext: plain(),
        }),
      ),
    ).toBe("CARD_INVALID");
    expect(code(() => validateEntry(new Uint8Array(100)))).toBe("MALFORMED");
    expect(code(() => validateEntry(new Uint8Array(ENTRY_LEN)))).toBe("MALFORMED");
  });
});

describe("the tag and the open algorithm", () => {
  it("the tag depends on the room tag key, the document nonce and the epoch", () => {
    const k = rnd(32);
    const n = rnd(16);
    const t = toHex(entryTag(k, n, 1n));
    expect(t.length).toBe(32);
    expect(toHex(entryTag(rnd(32), n, 1n))).not.toBe(t);
    expect(toHex(entryTag(k, rnd(16), 1n))).not.toBe(t);
    expect(toHex(entryTag(k, n, 2n))).not.toBe(t);
    expect(equalCt(randomTag(), new Uint8Array(16))).toBe(false); // never all zeros
  });

  it("finds my entry among others, by tag first, and across key generations (active first)", () => {
    const old = generateSealKeys();
    const active = generateSealKeys();
    const others = [generateSealKeys(), generateSealKeys()];
    const mine = plain();
    const roomTagKey = rnd(32);
    const nonce = rnd(16);
    // the sender sealed to my OLD generation (the card it validated was from before my rotation)
    const entries = [
      sealEntry({
        chainId: CHAIN,
        docCtx,
        address: "qor1x",
        recipient: recipientOf(others[0] as typeof old),
        plaintext: plain(),
      }),
      sealEntry({
        chainId: CHAIN,
        docCtx,
        address: "qor1me",
        recipient: recipientOf(old),
        plaintext: { ...mine, roomTagKey },
      }),
      sealEntry({
        chainId: CHAIN,
        docCtx,
        address: "qor1y",
        recipient: recipientOf(others[1] as typeof old),
        plaintext: plain(),
      }),
      dummyEntry(CHAIN),
    ];
    const tags = [randomTag(), entryTag(roomTagKey, nonce, 3n), randomTag(), randomTag()];
    const viaTag = findMyEntry({
      chainId: CHAIN,
      docCtx,
      address: "qor1me",
      generations: [active, old],
      entries,
      tags,
      myTag: entryTag(roomTagKey, nonce, 3n),
    });
    expect(viaTag?.index).toBe(1);
    expect(viaTag?.generation).toBe(1);
    const noTag = findMyEntry({
      chainId: CHAIN,
      docCtx,
      address: "qor1me",
      generations: [active, old],
      entries,
      tags,
    });
    expect(noTag?.index).toBe(1);
    expect(toHex(noTag?.plaintext.dek ?? new Uint8Array())).toBe(toHex(mine.dek));
    expect(
      findMyEntry({
        chainId: CHAIN,
        docCtx,
        address: "qor1nobody",
        generations: [active],
        entries,
        tags,
      }),
    ).toBeNull();
  });

  it("the exhaustive fallback stops at the retired-generation cap, the tag path does not", () => {
    const gens = Array.from({ length: 7 }, () => generateSealKeys());
    const roomTagKey = rnd(32);
    const nonce = rnd(16);
    const e = sealEntry({
      chainId: CHAIN,
      docCtx,
      address: "qor1me",
      recipient: recipientOf(gens[6] as (typeof gens)[number]),
      plaintext: { ...plain(), roomTagKey },
    });
    const args = {
      chainId: CHAIN,
      docCtx,
      address: "qor1me",
      generations: gens,
      entries: [e],
      tags: [entryTag(roomTagKey, nonce, 1n)],
    };
    expect(findMyEntry({ ...args, retiredCap: 4 })).toBeNull(); // generation 6 is past active + 4 retired
    expect(
      findMyEntry({ ...args, retiredCap: 4, myTag: entryTag(roomTagKey, nonce, 1n) })?.generation,
    ).toBe(6);
  });
});

describe("dummy entries (E-1)", () => {
  it("are valid entries that nobody can open, built on the real seal path", () => {
    const d = dummyEntry(CHAIN);
    expect(() => validateEntry(d)).not.toThrow();
    expect(
      openEntry({ chainId: CHAIN, docCtx, address: "qor1a", keys: generateSealKeys(), entry: d }),
    ).toBeNull();
  });

  it("the X25519 part of a dummy is a real public key: bit 255 is clear in every one of 400", () => {
    const throwaway = recipientOf(generateSealKeys());
    for (let i = 0; i < 400; i++) {
      const p = parseEnvelope(dummyEntry(CHAIN, throwaway));
      expect(((p.entries[0]?.x25519Ciphertext as Uint8Array)[31] as number) & 0x80).toBe(0);
    }
  });

  it("per-bit distinguisher over real and dummy entries finds no difference", () => {
    const n = Number(process.env.DISTINGUISHER_N ?? 600);
    const members = Array.from({ length: 3 }, () => generateSealKeys());
    const throwaway = recipientOf(generateSealKeys());
    const real = Array.from({ length: n }, (_, i) =>
      sealEntry({
        chainId: CHAIN,
        docCtx,
        address: `qor1m${i % 3}`,
        recipient: recipientOf(members[i % 3] as (typeof members)[number]),
        plaintext: plain(),
      }),
    );
    const dummy = Array.from({ length: n }, () => dummyEntry(CHAIN, throwaway));
    expect(() => assertIndistinguishable(real, dummy)).not.toThrow();
  }, 120_000);

  it("the control: dummies of random bytes with the real header ARE flagged", () => {
    const members = [generateSealKeys()];
    const real = Array.from({ length: 600 }, () =>
      sealEntry({
        chainId: CHAIN,
        docCtx,
        address: "a",
        recipient: recipientOf(members[0] as (typeof members)[number]),
        plaintext: plain(),
      }),
    );
    const bad = real.map((e) => {
      const d = e.slice();
      crypto.getRandomValues(d.subarray(1612, 1644)); // the X25519 ephemeral key position, measured by dev-tester
      return d;
    });
    expect(() => assertIndistinguishable(real, bad)).toThrow();
  }, 120_000);
});
