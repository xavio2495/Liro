import { v2 } from "@liro/envelope";
import { mldsa87 } from "@qorechain/pqc";
import { generateMnemonic } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { certifyDevice, describeDeviceCard, signDeviceListFor } from "../src/device.js";
import { handleFromData, newKeystoreData } from "../src/keystore/handle.js";

const NOW = new Date("2026-12-02T10:00:00Z");
const T = BigInt(Math.floor(NOW.getTime() / 1000));
const DAY = 86_400n;
const code = (f: () => unknown): string | undefined => {
  try {
    f();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};
const account = async () =>
  (
    await handleFromData(
      await newKeystoreData({
        mnemonic: generateMnemonic(256),
        network: "diana",
        sendNetworks: [],
      }),
    )
  ).identity();
const dsa = () => mldsa87.keygen(crypto.getRandomValues(new Uint8Array(32))).publicKey;
const dev = (n: number) => new Uint8Array(16).fill(n);
const chat = (n: number, extra: object = {}) => ({
  deviceId: dev(n),
  sigAlg: 2 as const,
  mlsSigKey: dsa(),
  receiptKey: dsa(),
  capabilities: ["chat" as const, "receipts" as const],
  ...extra,
});
const signer = (n: number, extra: object = {}) =>
  chat(n, { capabilities: ["chat", "sign-manifest"], manifestKey: dsa(), ...extra });

describe("card lifetime", () => {
  it("a manifest-signing card cannot be given more than 24 hours, whatever is asked", async () => {
    const id = await account();
    for (const life of [DAY + 1n, 2n * DAY, 30n * DAY, 31n * DAY])
      expect(
        code(() => certifyDevice(id, signer(1, { expiresAt: T + life }), 1n, NOW)),
        String(life),
      ).toBeDefined();
    expect(certifyDevice(id, signer(1, { expiresAt: T + DAY }), 1n, NOW).card.expiresAt).toBe(
      T + DAY,
    );
  });

  it("a card cannot outlive 30 days, expire within a minute, or be issued with absurd numbers", async () => {
    const id = await account();
    expect(
      code(() => certifyDevice(id, chat(1, { expiresAt: T + 31n * DAY }), 1n, NOW)),
    ).toBeDefined();
    expect(code(() => certifyDevice(id, chat(1, { expiresAt: T + 59n }), 1n, NOW))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(code(() => certifyDevice(id, chat(1, { expiresAt: T - 5n }), 1n, NOW))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(code(() => certifyDevice(id, chat(1, { expiresAt: 2n ** 64n }), 1n, NOW))).toBeDefined();
    expect(code(() => certifyDevice(id, chat(1), -1n, NOW))).toBeDefined();
    expect(code(() => certifyDevice(id, chat(1), 2n ** 64n, NOW))).toBeDefined();
  });

  it("a manifest key that equals another key of the card, or has the wrong size, is refused", async () => {
    const id = await account();
    const k = dsa();
    expect(
      code(() => certifyDevice(id, signer(1, { manifestKey: k, mlsSigKey: k }), 1n, NOW)),
    ).toBeDefined();
    expect(
      code(() => certifyDevice(id, signer(1, { manifestKey: k, receiptKey: k }), 1n, NOW)),
    ).toBeDefined();
    expect(
      code(() => certifyDevice(id, signer(1, { manifestKey: new Uint8Array(32) }), 1n, NOW)),
    ).toBeDefined();
    expect(
      code(() => certifyDevice(id, signer(1, { manifestKey: new Uint8Array(0) }), 1n, NOW)),
    ).toBeDefined();
  });
});

describe("what the terminal shows", () => {
  it("control, escape and bidi characters in a display name never reach the summary", async () => {
    const id = await account();
    for (const name of ["a\u001b[2Jb", "a\rb", "a\nb", "a‮b", "a\u0000b", "a\u009bb", "‏x"])
      expect(
        code(() => certifyDevice(id, chat(1, { displayName: name }), 1n, NOW)),
        JSON.stringify(name),
      ).toBe("INVALID_ARGUMENT");
  });

  it("a card signed by us but carrying a hostile name is still escaped when it is described", async () => {
    // a card that predates the name rules, or came through another tool: describeDeviceCard must not trust the name
    const id = await account();
    const c = certifyDevice(id, chat(1, { displayName: "ok" }), 1n, NOW).card;
    for (const name of ["a\u001b[2Jb", "a\rb", "a\nb", "a‮b", "a\u009bb", "a b"]) {
      const lines = describeDeviceCard({ ...c, displayName: name });
      expect(lines, JSON.stringify(name)).toHaveLength(describeDeviceCard(c).length);
      const text = lines.join("");
      const bad = [...text].filter((ch) => {
        const c = ch.codePointAt(0) as number;
        return (
          c < 0x20 ||
          (c >= 0x7f && c <= 0x9f) ||
          (c >= 0x202a && c <= 0x202e) ||
          c === 0x2028 ||
          c === 0x2029 ||
          (c >= 0x2066 && c <= 0x2069)
        );
      });
      expect(bad, JSON.stringify(name)).toEqual([]);
    }
  });
});

describe("device lists", () => {
  it("any list containing a manifest-signing device is limited to 24 hours, even if asked for longer", async () => {
    const id = await account();
    const chatCard = certifyDevice(id, chat(1), 1n, NOW).bytes;
    const signCard = certifyDevice(id, signer(2), 1n, NOW).bytes;
    for (const life of [DAY + 1n, 7n * DAY, 30n * DAY])
      expect(
        code(() =>
          signDeviceListFor(
            id,
            { cards: [chatCard, signCard], seq: 1n, lastSeq: 0n, validForSeconds: life },
            NOW,
          ),
        ),
      ).toBe("CARD_INVALID");
    const ok = signDeviceListFor(id, { cards: [chatCard, signCard], seq: 1n, lastSeq: 0n }, NOW);
    expect(ok.list.validUntil - ok.list.issuedAt).toBe(DAY);
    expect(
      code(() =>
        signDeviceListFor(
          id,
          { cards: [chatCard], seq: 1n, lastSeq: 0n, validForSeconds: 7n * DAY },
          NOW,
        ),
      ),
    ).toBeUndefined();
  });

  it("the sequence number must be strictly above the last one signed, including at the edges", async () => {
    const id = await account();
    const c = certifyDevice(id, chat(1), 1n, NOW).bytes;
    for (const [seq, lastSeq] of [
      [5n, 5n],
      [4n, 5n],
      [0n, 0n],
      [-1n, -2n],
    ] as const)
      expect(
        code(() => signDeviceListFor(id, { cards: [c], seq, lastSeq }, NOW)),
        `${seq}/${lastSeq}`,
      ).toBeDefined();
    expect(
      code(() => signDeviceListFor(id, { cards: [c], seq: 6n, lastSeq: 5n }, NOW)),
    ).toBeUndefined();
    expect(
      code(() => signDeviceListFor(id, { cards: [c], seq: 2n ** 64n, lastSeq: 5n }, NOW)),
    ).toBeDefined();
  });

  it("only this account's own, valid, current, listed-once cards go on the list", async () => {
    const id = await account();
    const other = await account();
    const mine = certifyDevice(id, chat(1), 1n, NOW).bytes;
    const theirs = certifyDevice(other, chat(2), 1n, NOW).bytes;
    const expired = certifyDevice(id, chat(3, { expiresAt: T + 120n }), 1n, NOW).bytes;
    const future = certifyDevice(id, chat(4), 1n, new Date(NOW.getTime() + 3_600_000)).bytes;
    const tampered = Uint8Array.from(mine);
    tampered[tampered.length - 5] ^= 1; // inside the signature
    const req = (cards: Uint8Array[]) => ({ cards, seq: 1n, lastSeq: 0n });
    expect(code(() => signDeviceListFor(id, req([mine, theirs]), NOW))).toBe("CARD_INVALID");
    expect(code(() => signDeviceListFor(id, req([mine, tampered]), NOW))).toBe("CARD_INVALID");
    expect(code(() => signDeviceListFor(id, req([mine, mine]), NOW))).toBe("INVALID_ARGUMENT");
    expect(code(() => signDeviceListFor(id, req([mine, future]), NOW))).toBe("CARD_INVALID");
    expect(
      code(() => signDeviceListFor(id, req([mine, expired]), new Date(NOW.getTime() + 121_000))),
    ).toBe("CARD_INVALID");
    expect(code(() => signDeviceListFor(id, req([mine, new Uint8Array(10)]), NOW))).toBe(
      "CARD_INVALID",
    );
    expect(code(() => signDeviceListFor(id, req([mine]), NOW))).toBeUndefined();
  });

  // KNOWN GAP (reported to dev-1): a list holds only card hashes, so only this module can see that two listed cards are
  // for the same device. An old card (say one that could sign manifests) listed beside its replacement stays valid.
  it.fails("a device has one card on the list: an older card of the same device is refused or dropped", async () => {
    const id = await account();
    const old = certifyDevice(id, signer(7), 1n, NOW).bytes;
    const replacement = certifyDevice(id, chat(7), 2n, NOW).bytes;
    const r = signDeviceListFor(id, { cards: [old, replacement], seq: 1n, lastSeq: 0n }, NOW);
    expect(r.list.cards).toHaveLength(1);
  });
});
