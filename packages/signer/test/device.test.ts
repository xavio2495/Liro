import { v2 } from "@liro/envelope";
import { mldsa87 } from "@qorechain/pqc";
import { generateMnemonic } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { certifyDevice, describeDeviceCard, signDeviceListFor } from "../src/device.js";
import { handleFromData, newKeystoreData } from "../src/keystore/handle.js";

const NOW = new Date("2026-12-02T10:00:00Z");
const T = BigInt(Math.floor(NOW.getTime() / 1000));
const code = (f: () => unknown): string | undefined => {
  try {
    f();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};
const account = async () => {
  const d = await newKeystoreData({
    mnemonic: generateMnemonic(256),
    network: "diana",
    sendNetworks: [],
  });
  return (await handleFromData(d)).identity();
};
const dsa = () => mldsa87.keygen(crypto.getRandomValues(new Uint8Array(32))).publicKey;
const dev = (n: number) => new Uint8Array(16).fill(n);
const chatReq = (n: number, extra: object = {}) => ({
  deviceId: dev(n),
  sigAlg: 2 as const,
  mlsSigKey: dsa(),
  receiptKey: dsa(),
  capabilities: ["chat" as const, "receipts" as const],
  ...extra,
});

describe("certifyDevice", () => {
  it("signs a chat+receipts card under the account key, 7 days by default, and the envelope verifies it", async () => {
    const id = await account();
    const c = certifyDevice(id, chatReq(1), 1n, NOW);
    expect(v2.verifyDeviceCardSignature(id.pqc.publicKey, c.card)).toBe(true);
    expect(c.card.expiresAt - c.card.issuedAt).toBe(7n * 86_400n);
    expect(c.card.manifestKey.length).toBe(0);
    expect(v2.decodeDeviceCard(c.bytes).seq).toBe(1n);
    expect(c.summary.join("\n")).not.toMatch(/SIGN-MANIFEST/);
  });

  it("a sign-manifest card needs its own ML-DSA manifest key, lives at most 24 hours, and is highlighted", async () => {
    const id = await account();
    const manifestKey = dsa();
    const c = certifyDevice(
      id,
      chatReq(2, { capabilities: ["chat", "sign-manifest"], manifestKey }),
      2n,
      NOW,
    );
    expect(c.card.expiresAt - c.card.issuedAt).toBe(86_400n);
    expect(c.summary.join("\n")).toMatch(
      /SIGN-MANIFEST: this device will be able to sign documents AS YOU/,
    );
    // no manifest key, the receipt key reused as the manifest key, or a longer life: refused
    expect(
      code(() => certifyDevice(id, chatReq(3, { capabilities: ["sign-manifest"] }), 3n, NOW)),
    ).toBe("CARD_INVALID");
    const rk = dsa();
    expect(
      code(() =>
        certifyDevice(
          id,
          chatReq(4, { receiptKey: rk, manifestKey: rk, capabilities: ["sign-manifest"] }),
          4n,
          NOW,
        ),
      ),
    ).toBe("CARD_INVALID");
    expect(
      code(() =>
        certifyDevice(
          id,
          chatReq(5, { manifestKey, capabilities: ["sign-manifest"], expiresAt: T + 2n * 86_400n }),
          5n,
          NOW,
        ),
      ),
    ).toBe("CARD_INVALID");
    // a card WITHOUT sign-manifest drops any manifest key it was handed
    expect(certifyDevice(id, chatReq(6, { manifestKey }), 6n, NOW).card.manifestKey.length).toBe(0);
  });

  it("refuses bad requests: ids, capabilities, expiry, names", async () => {
    const id = await account();
    const bad = (r: object) =>
      code(() => certifyDevice(id, { ...chatReq(1), ...r } as never, 1n, NOW));
    expect(bad({ deviceId: new Uint8Array(15) })).toBe("INVALID_ARGUMENT");
    expect(bad({ capabilities: [] })).toBe("INVALID_ARGUMENT");
    expect(bad({ capabilities: ["chat", "chat"] })).toBe("INVALID_ARGUMENT");
    expect(bad({ capabilities: ["admin"] })).toBe("INVALID_ARGUMENT");
    expect(bad({ expiresAt: T + 30n })).toBe("INVALID_ARGUMENT");
    expect(bad({ expiresAt: T + 31n * 86_400n })).toBe("CARD_INVALID");
    expect(bad({ displayName: " padded" })).toBe("INVALID_ARGUMENT");
    expect(bad({ displayName: "x‮y" })).toBe("INVALID_ARGUMENT");
    expect(bad({ sigAlg: 1, mlsSigKey: new Uint8Array(33) })).toBe("CARD_INVALID");
    expect(bad({ sigAlg: 1, mlsSigKey: new Uint8Array(32).fill(7) })).toBeUndefined();
  });

  it("control characters in a display name cannot reach the terminal summary", async () => {
    const id = await account();
    const c = certifyDevice(id, chatReq(1, { displayName: "Phone" }), 1n, NOW);
    const forged = { ...c.card, displayName: "Phone\u001b[2J" };
    expect(describeDeviceCard(forged).join("\n")).not.toContain("\u001b");
  });
});

describe("signDeviceListFor", () => {
  it("lists the cards it can verify, sorted, valid 7 days, sequence above the last", async () => {
    const id = await account();
    const a = certifyDevice(id, chatReq(1), 1n, NOW);
    const b = certifyDevice(id, chatReq(2), 2n, NOW);
    const r = signDeviceListFor(id, { cards: [b.bytes, a.bytes], seq: 5n, lastSeq: 4n }, NOW);
    expect(v2.verifyDeviceListSignature(id.pqc.publicKey, r.list)).toBe(true);
    expect(r.list.validUntil - r.list.issuedAt).toBe(7n * 86_400n);
    const hashes = [a.hash, b.hash].sort();
    expect(r.list.cards.map((h) => Buffer.from(h).toString("hex"))).toEqual(hashes);
    expect(v2.deviceListCovers(r.list, T + 100n, Uint8Array.from(Buffer.from(a.hash, "hex")))).toBe(
      true,
    );
    expect(r.summary.join("\n")).toMatch(/devices\s+2/);
  });

  it("never signs a lower or equal sequence number", async () => {
    const id = await account();
    const a = certifyDevice(id, chatReq(1), 1n, NOW);
    for (const seq of [3n, 4n]) {
      expect(code(() => signDeviceListFor(id, { cards: [a.bytes], seq, lastSeq: 4n }, NOW))).toBe(
        "INVALID_ARGUMENT",
      );
    }
  });

  it("a list with a sign-manifest device lasts at most 24 hours, even if asked for longer", async () => {
    const id = await account();
    const s = certifyDevice(
      id,
      chatReq(1, { capabilities: ["sign-manifest"], manifestKey: dsa() }),
      1n,
      NOW,
    );
    const r = signDeviceListFor(id, { cards: [s.bytes], seq: 1n, lastSeq: 0n }, NOW);
    expect(r.list.validUntil - r.list.issuedAt).toBe(86_400n);
    expect(r.summary.join("\n")).toMatch(/SIGN DOCUMENTS AS YOU/);
    expect(
      code(() =>
        signDeviceListFor(
          id,
          { cards: [s.bytes], seq: 2n, lastSeq: 1n, validForSeconds: 2n * 86_400n },
          NOW,
        ),
      ),
    ).toBe("CARD_INVALID");
  });

  it("refuses cards that are not this account's, forged, expired, duplicated or from the future", async () => {
    const id = await account();
    const other = await account();
    const good = certifyDevice(id, chatReq(1), 1n, NOW);
    const foreign = certifyDevice(other, chatReq(2), 1n, NOW);
    const l = (cards: Uint8Array[], at = NOW) =>
      code(() => signDeviceListFor(id, { cards, seq: 1n, lastSeq: 0n }, at));
    expect(l([foreign.bytes])).toBe("CARD_INVALID");
    expect(l([good.bytes, good.bytes])).toBe("INVALID_ARGUMENT");
    expect(l([new Uint8Array([1, 2, 3])])).toBe("CARD_INVALID");
    expect(l([good.bytes], new Date(NOW.getTime() + 8 * 86_400_000))).toBe("CARD_INVALID"); // expired
    expect(l([good.bytes], new Date(NOW.getTime() - 3_600_000))).toBe("CARD_INVALID"); // issued in the future
    // a card whose signature bytes were flipped is refused: only cards this account signed are listed
    const flipped = Uint8Array.from(good.bytes);
    flipped[flipped.length - 5] = (flipped[flipped.length - 5] as number) ^ 1;
    expect(l([flipped])).toBe("CARD_INVALID");
    expect(
      code(() =>
        signDeviceListFor(
          id,
          {
            cards: Array.from(
              { length: 65 },
              (_, i) => certifyDevice(id, chatReq((i % 250) + 1), BigInt(i + 1), NOW).bytes,
            ),
            seq: 1n,
            lastSeq: 0n,
          },
          NOW,
        ),
      ),
    ).toBeDefined();
  });
});
