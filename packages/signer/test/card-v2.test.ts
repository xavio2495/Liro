import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { v2 } from "@liro/envelope";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, describe, expect, it } from "vitest";
import { issueCardV2, keysCard } from "../src/card-v2.js";
import type { ChainState } from "../src/chain.js";
import { type Network, SignerError } from "../src/config.js";
import type { KeysIO } from "../src/keys-cmd.js";
import { decryptKeystore, encryptKeystore } from "../src/keystore/crypto.js";
import { decodeKeystoreData, encodeKeystoreData } from "../src/keystore/data.js";
import { readKeystoreFile, writeKeystoreFile } from "../src/keystore/file.js";
import { handleFromData, newKeystoreData } from "../src/keystore/handle.js";

const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const PASS = "a long enough passphrase";
const NET = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  profile: "diana",
} as unknown as Network;
const root = mkdtempSync(join(tmpdir(), "liro-card2-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const io = (): KeysIO => ({ passphrase: async () => PASS, ask: async () => "", say: () => {} });
const code = (f: () => unknown): string | undefined => {
  try {
    f();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

async function fixture(name: string) {
  const dir = join(root, name);
  mkdirSync(dir);
  const path = join(dir, "keystore.json");
  const data = await newKeystoreData({
    mnemonic: generateMnemonic(256),
    network: "diana",
    sendNetworks: [],
  });
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  const read = () =>
    decodeKeystoreData(
      decryptKeystore(readKeystoreFile(path, { allowWeakKdf: true }), PASS, { allowWeakKdf: true }),
    );
  const id = (await handleFromData(read())).identity();
  const state = (
    over: Partial<Pick<ChainState, "pqc" | "kem">> = {},
  ): Pick<ChainState, "pqc" | "kem"> => ({
    pqc: { registered: true, publicKey: id.pqc.publicKey },
    kem: { registered: true, publicKey: id.seal.mlkemPublicKey, registeredHeight: 777n },
    ...over,
  });
  return { dir, path, read, id, state };
}
const NOW = new Date("2026-12-02T10:00:00Z");

describe("issueCardV2", () => {
  it("issues a card that verifies, is bound to the registration height, and defaults to 7 days", async () => {
    const f = await fixture("ok");
    const r = issueCardV2({
      id: f.id,
      net: NET,
      state: f.state(),
      seq: 1n,
      now: NOW,
      displayName: "Alice Ltd",
    });
    const back = v2.decodeCardV2(r.bytes);
    expect(v2.verifyCardV2Signature(f.id.pqc.publicKey, back)).toBe(true);
    expect(back.kemRegisteredHeight).toBe(777n);
    expect(back.expiresAt - back.issuedAt).toBe(7n * 86_400n);
    expect(back.displayName).toBe("Alice Ltd");
    expect(back.seq).toBe(1n);
    expect(r.hash).toBe(Buffer.from(v2.cardV2Hash(r.bytes)).toString("hex"));
    // a reader whose chain shows a LATER registration cannot check it, and says so instead of calling it a forgery
    const later = v2.judgeCardV2(back, {
      accountKeys: [f.id.pqc.publicKey],
      kem: { publicKey: f.id.seal.mlkemPublicKey, registeredHeight: 900n },
      anchoredAt: back.issuedAt,
    });
    expect(later).toMatchObject({ ok: false, unverifiable: true });
  });

  it("never guesses the EVM chain id: a profile that does not name it gets no card", async () => {
    const f = await fixture("noevm");
    const { evmChainId: _drop, ...bare } = NET as unknown as Record<string, unknown>;
    expect(
      code(() =>
        issueCardV2({
          id: f.id,
          net: bare as unknown as Network,
          state: f.state(),
          seq: 1n,
          now: NOW,
        }),
      ),
    ).toBe("INVALID_ARGUMENT");
    // and the card carries the profile's own id
    const card = v2.decodeCardV2(
      issueCardV2({ id: f.id, net: NET, state: f.state(), seq: 1n, now: NOW }).bytes,
    );
    expect(card.evmChainId).toBe(9800);
  });

  it("the embedded card text must be the SDK's canonical text: a trailing newline or a changed case is refused, not issued", async () => {
    const f = await fixture("canon");
    const good = issueCardV2({ id: f.id, net: NET, state: f.state(), seq: 1n, now: NOW }).card;
    const { signature: _s, ...body } = good;
    // the text the issue path produced regenerates itself: what a reader will require
    const { recipientCardText } = await import("@qorechain/qoreseal");
    expect(good.cardText).toBe(recipientCardText(v2.parseCardText(good.cardText)));
    for (const cardText of [
      `${good.cardText}\n`,
      good.cardText.replace(good.account, good.account.toUpperCase()),
      good.cardText.replace("QoreSeal recipient card v1", "QoreSeal recipient card V1"),
    ]) {
      expect(() => v2.signCardV2(f.id.pqc.secretKey, { ...body, cardText })).toThrow();
    }
    // a card whose text was altered AFTER signing does not decode either
    const bytes = v2.encodeCardV2(good);
    const tampered = Buffer.from(bytes)
      .toString("latin1")
      .replace(good.account, good.account.toUpperCase());
    expect(() => v2.decodeCardV2(Uint8Array.from(Buffer.from(tampered, "latin1")))).toThrow();
  });

  it("refuses keys the chain does not show, a missing registration height, and out-of-range choices", async () => {
    const f = await fixture("refuse");
    const args = { id: f.id, net: NET, seq: 1n, now: NOW };
    expect(
      code(() =>
        issueCardV2({
          ...args,
          state: f.state({ pqc: { registered: true, publicKey: new Uint8Array(2592).fill(2) } }),
        }),
      ),
    ).toBe("PQC_KEY_MISMATCH");
    expect(
      code(() => issueCardV2({ ...args, state: f.state({ pqc: { registered: false } as never }) })),
    ).toBe("PQC_KEY_MISMATCH");
    expect(
      code(() => issueCardV2({ ...args, state: f.state({ kem: { registered: false } }) })),
    ).toBe("ORDER_NEEDS_KEM_KEY");
    expect(
      code(() =>
        issueCardV2({
          ...args,
          state: f.state({
            kem: {
              registered: true,
              publicKey: new Uint8Array(1568).fill(3),
              registeredHeight: 1n,
            },
          }),
        }),
      ),
    ).toBe("KEM_KEY_MISMATCH");
    expect(
      code(() =>
        issueCardV2({
          ...args,
          state: f.state({ kem: { registered: true, publicKey: f.id.seal.mlkemPublicKey } }),
        }),
      ),
    ).toBe("NETWORK_UNAVAILABLE");
    for (const ttlDays of [0, 31, 1.5])
      expect(code(() => issueCardV2({ ...args, state: f.state(), ttlDays }))).toBe(
        "INVALID_ARGUMENT",
      );
    for (const displayName of ["  padded ", "bell\u0007", "rtl‮evil", "x".repeat(65)]) {
      expect(code(() => issueCardV2({ ...args, state: f.state(), displayName }))).toBe(
        "INVALID_ARGUMENT",
      );
    }
    expect(
      issueCardV2({ ...args, state: f.state(), ttlDays: 30 }).card.expiresAt -
        BigInt(Math.floor(NOW.getTime() / 1000)),
    ).toBe(30n * 86_400n);
  });
});

describe("keys card", () => {
  it("advances the card sequence number in the keystore before the card leaves, and every card is distinct", async () => {
    const f = await fixture("cmd");
    // hermetic: the diana profile now pins a LiroKeyStatus, so say plainly that no watermark is read here
    const deps = {
      readState: async () => f.state(),
      now: () => NOW,
      readWatermark: async () => null,
    };
    const out = join(f.dir, "card.bin");
    const a = await keysCard({ io: io(), path: f.path, allowWeakKdf: true, net: NET, out, deps });
    expect(a.seq).toBe("1");
    expect(a.watermarkChecked).toBe(false);
    expect(a.notes.join(" ")).toMatch(/cardsNotBefore/);
    expect(f.read().counters.cardSeq).toBe(1);
    expect(v2.decodeCardV2(readFileSync(out)).seq).toBe(1n);
    const b = await keysCard({ io: io(), path: f.path, allowWeakKdf: true, net: NET, deps });
    expect(b.seq).toBe("2");
    expect(b.hash).not.toBe(a.hash);
    expect(f.read().counters.cardSeq).toBe(2);
    // a refused issue does not burn a sequence number
    const bad = {
      readState: async () => f.state({ kem: { registered: false } }),
      now: () => NOW,
      readWatermark: async () => null,
    };
    await expect(
      keysCard({ io: io(), path: f.path, allowWeakKdf: true, net: NET, deps: bad }),
    ).rejects.toMatchObject({ code: "ORDER_NEEDS_KEM_KEY" });
    expect(f.read().counters.cardSeq).toBe(2);
  });
});

describe("keys card and the cards watermark", () => {
  const T0 = new Date("2026-12-02T10:00:00Z");
  const sec = (d: Date) => Math.floor(d.getTime() / 1000);
  const base = async (name: string) => {
    const f = await fixture(name);
    return { f, common: { io: io(), path: f.path, allowWeakKdf: true, net: NET } };
  };

  it("not configured: the card is issued and says plainly that the watermark was not checked", async () => {
    const { f, common } = await base("wm-none");
    const r = await keysCard({
      ...common,
      deps: { readState: async () => f.state(), now: () => T0, readWatermark: async () => null },
    });
    expect(r.watermarkChecked).toBe(false);
    expect(r.notes.join(" ")).toMatch(/NOT checked/);
  });

  it("outside the testnet an unread watermark is a refusal, not a note", async () => {
    const { f, common } = await base("wm-main");
    const mainnet = { ...NET, profile: "vladi" } as unknown as Network;
    await expect(
      keysCard({
        ...common,
        net: mainnet,
        deps: { readState: async () => f.state(), now: () => T0, readWatermark: async () => null },
      }),
    ).rejects.toMatchObject({ code: "WATERMARK_UNREAD" });
    expect(f.read().counters.cardSeq).toBe(0);
  });

  it("a watermark in the past or now lets the card through, and the value is reported", async () => {
    const { f, common } = await base("wm-ok");
    const r = await keysCard({
      ...common,
      deps: {
        readState: async () => f.state(),
        now: () => T0,
        readWatermark: async () => BigInt(sec(T0) - 100),
      },
    });
    expect(r.watermarkChecked).toBe(true);
    expect(r.cardsNotBefore).toBe(String(sec(T0) - 100));
    expect(r.notes).toEqual([]);
  });

  it("a watermark ahead refuses without --wait and says how long, and burns no card number", async () => {
    const { f, common } = await base("wm-ahead");
    const deps = {
      readState: async () => f.state(),
      now: () => T0,
      readWatermark: async () => BigInt(sec(T0) + 120),
    };
    await expect(keysCard({ ...common, deps })).rejects.toMatchObject({
      code: "CARD_BELOW_WATERMARK",
      message: expect.stringMatching(/about 120 seconds/),
    });
    expect(f.read().counters.cardSeq).toBe(0);
  });

  it("--wait sleeps until the watermark has passed, then issues; the clock the card uses is the later one", async () => {
    const { f, common } = await base("wm-wait");
    let t = T0.getTime();
    let slept = 0;
    const deps = {
      readState: async () => f.state(),
      now: () => new Date(t),
      readWatermark: async () => BigInt(sec(T0) + 30),
      sleep: async (ms: number) => {
        slept = ms;
        t += ms;
      },
    };
    const r = await keysCard({ ...common, wait: true, deps });
    expect(slept).toBe(31_000);
    expect(r.watermarkChecked).toBe(true);
    expect(BigInt(r.issuedAt)).toBeGreaterThanOrEqual(BigInt(sec(T0) + 30));
    expect(r.notes.join(" ")).toMatch(/waited 31 seconds/);
  });

  it("a watermark that keeps rising is reported as such and nothing is issued; a far-future one is a clock problem", async () => {
    const { f, common } = await base("wm-dos");
    let t = T0.getTime();
    let reads = 0;
    const deps = {
      readState: async () => f.state(),
      now: () => new Date(t),
      readWatermark: async () => BigInt(sec(new Date(t)) + (++reads === 1 ? 20 : 200)),
      sleep: async (ms: number) => {
        t += ms;
      },
    };
    await expect(keysCard({ ...common, wait: true, deps })).rejects.toMatchObject({
      code: "CARD_WATERMARK_RAISED_AGAIN",
    });
    expect(f.read().counters.cardSeq).toBe(0);
    await expect(
      keysCard({
        ...common,
        wait: true,
        deps: { ...deps, readWatermark: async () => BigInt(sec(new Date(t)) + 4000) },
      }),
    ).rejects.toMatchObject({ code: "CARD_BELOW_WATERMARK" });
  });
});
