import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { v2 } from "@liro/envelope";
import { sealKeysFromSeed } from "@qorechain/qoreseal";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, describe, expect, it } from "vitest";
import { b64u, unb64u } from "../src/bridge/crypto.js";
import type { ChainContext, RouteCtx } from "../src/bridge/routes.js";
import { certifyDevice } from "../src/bridge/routes-device.js";
import { vaultEnrol } from "../src/bridge/routes-vault.js";
import type { BridgeUi } from "../src/bridge/server.js";
import { SignerError } from "../src/config.js";
import { shortFingerprint } from "../src/device.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import { encodeKeystoreData } from "../src/keystore/data.js";
import { writeKeystoreFile } from "../src/keystore/file.js";
import { legacyKeystoreData, newKeystoreData } from "../src/keystore/handle.js";
import { type KeystoreSession, openKeystoreSession } from "../src/keystore/session.js";
import { unwrapSeedForVault, WRAPPED_SEED_BYTES } from "../src/vault-wrap.js";

const PASS = "a long enough passphrase";
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const ORIGIN = "https://vault.example";
const root = mkdtempSync(join(tmpdir(), "liro-vault-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const rnd = (n: number) => new Uint8Array(randomBytes(n));
const NOW = new Date(1_800_000_000_000);

async function keystore(legacy = false): Promise<KeystoreSession> {
  const dir = mkdtempSync(join(root, "k-"));
  const path = join(dir, "keystore.json");
  const args = { mnemonic: generateMnemonic(256), network: "diana", sendNetworks: [] };
  const data = legacy ? await legacyKeystoreData(args) : await newKeystoreData(args);
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  return openKeystoreSession({ path, passphrase: async () => PASS, allowWeakKdf: true });
}

/** the chain says: this account's registered KEM key is `kem` (undefined = none) */
const chainWith = (kem: Uint8Array | undefined): ChainContext =>
  ({
    reader: { kemKeyOf: async () => (kem ? { publicKey: kem, registeredHeight: 5n } : null) },
    keys: { account20: () => new Uint8Array(20) },
  }) as never;

function ctxFor(
  ks: KeystoreSession,
  chain: ChainContext,
  o: { answer?: boolean; vaultOrigins?: string[] } = {},
) {
  const asked: Array<{ title: string; lines: string[] }> = [];
  const ctx: RouteCtx = {
    path: "/v2/vault/enrol",
    origin: "https://app.example",
    now: () => NOW,
    ks,
    id: ks.handle.identity(),
    ui: {} as BridgeUi,
    sessionId: "s1",
    sessionAlive: () => true,
    seals: undefined as never,
    signed: undefined as never,
    net: () => ({}) as never,
    chain: async () => chain,
    sealResult: () => "",
    vaultOrigins: o.vaultOrigins ?? [ORIGIN],
    confirm: async (op) => {
      asked.push(op);
      if (o.answer === false) throw new SignerError("CONFIRM_REFUSED", "refused");
    },
  };
  return { ctx, asked };
}

/** what the vault holds: its enrolment key pair and its device key */
const vaultKeys = () => {
  const kem = sealKeysFromSeed(rnd(32));
  return {
    kemPublicKey: kem.mlkemPublicKey,
    kemSecretKey: kem.mlkemSecretKey,
    devicePublicKey: rnd(2592),
  };
};
const body = (v: ReturnType<typeof vaultKeys>, nonce = rnd(32), vaultOrigin = ORIGIN) => ({
  vaultOrigin,
  kemPublicKey: b64u(v.kemPublicKey),
  devicePublicKey: b64u(v.devicePublicKey),
  nonce: b64u(nonce),
});
const code = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("vault/enrol", () => {
  it("wraps the active seal seed for the vault, with a receipts-only card, after one confirmation that says what it gives", async () => {
    const ks = await keystore();
    const mine = ks.handle.identity().seal;
    const { ctx, asked } = ctxFor(ks, chainWith(mine.mlkemPublicKey));
    const v = vaultKeys();
    const nonce = rnd(32);
    const out = (await vaultEnrol.run(ctx, body(v, nonce))) as Record<string, string>;

    // one prompt, with the origin, the key fingerprint both sides show, the plain sentence and the card facts
    expect(asked).toHaveLength(1);
    const text = (asked[0]?.lines ?? []).join("\n");
    expect(text).toContain(ORIGIN);
    expect(text).toContain(ks.handle.address);
    expect(text).toContain(
      shortFingerprint(new Uint8Array(Buffer.concat([v.kemPublicKey, v.devicePublicKey]))),
    );
    expect(text).toContain(
      `this lets the vault at ${ORIGIN} open documents sealed to your current key on this device; it cannot sign as you; its compromise reads every document sealed to this key`,
    );
    expect(text).toContain("it cannot be forced to");
    expect(text).toContain("Vault vault.example");

    // the vault unwraps exactly the seed that expands to this account's registered key
    const wrapped = unb64u(out.wrappedSeed as string, WRAPPED_SEED_BYTES);
    const binding = {
      nonce,
      account: ks.handle.address,
      vaultOrigin: ORIGIN,
      kemPublicKey: v.kemPublicKey,
      sealKeyHash: new Uint8Array(Buffer.from(out.sealKeyHash as string, "hex")),
    };
    const seed = unwrapSeedForVault(v.kemSecretKey, wrapped, binding);
    expect(
      Buffer.from(sealKeysFromSeed(seed).mlkemPublicKey).equals(Buffer.from(mine.mlkemPublicKey)),
    ).toBe(true);
    expect(out.sealKeyHash).toBe(ks.handle.generations().seal[0]?.kemKeyId);
    expect(BigInt(out.expiresAt as string)).toBe(
      BigInt(Math.floor(NOW.getTime() / 1000)) + 7n * 86_400n,
    );

    // the card: receipts only, no chat key, the vault's own key, a name that marks it
    const card = v2.decodeDeviceCard(unb64u(out.deviceCard as string));
    expect(card.sigAlg).toBe(0);
    expect(card.mlsSigKey).toHaveLength(0);
    expect(card.caps).toBe(v2.CAPS.receipts);
    expect(Buffer.from(card.receiptKey).equals(Buffer.from(v.devicePublicKey))).toBe(true);
    expect(card.displayName).toBe("Vault vault.example");
    expect(card.account).toBe(ks.handle.address);
    expect(await ks.counter("cardSeq")).toBe(1); // the number was used up before the signature left

    // nothing else in the answer carries the seed in the clear
    const flat = JSON.stringify(out);
    expect(flat).not.toContain(Buffer.from(seed).toString("hex"));
    expect(flat).not.toContain(b64u(seed));
  });

  it("refuses before asking anyone: an origin that was not configured, a legacy account, a chain with another or no key", async () => {
    const ks = await keystore();
    const mine = ks.handle.identity().seal.mlkemPublicKey;
    const v = vaultKeys();
    const a = ctxFor(ks, chainWith(mine));
    expect(await code(vaultEnrol.run(a.ctx, body(v, rnd(32), "https://evil.example")))).toBe(
      "VAULT_ORIGIN_NOT_ALLOWED",
    );
    expect(
      await code(vaultEnrol.run(ctxFor(ks, chainWith(mine), { vaultOrigins: [] }).ctx, body(v))),
    ).toBe("VAULT_ORIGIN_NOT_ALLOWED");
    const other = ctxFor(ks, chainWith(sealKeysFromSeed(rnd(32)).mlkemPublicKey));
    expect(await code(vaultEnrol.run(other.ctx, body(v)))).toBe("KEM_MISMATCH");
    const none = ctxFor(ks, chainWith(undefined));
    expect(await code(vaultEnrol.run(none.ctx, body(v)))).toBe("KEM_NOT_REGISTERED");
    const legacy = await keystore(true);
    const l = ctxFor(legacy, chainWith(legacy.handle.identity().seal.mlkemPublicKey));
    expect(await code(vaultEnrol.run(l.ctx, body(v)))).toBe("NO_SEPARABLE_SEED");
    expect([a.asked, other.asked, none.asked, l.asked].every((x) => x.length === 0)).toBe(true);
    expect(await ks.counter("cardSeq")).toBe(0);
  });

  it("a refusal in the terminal returns nothing and uses no card number", async () => {
    const ks = await keystore();
    const { ctx } = ctxFor(ks, chainWith(ks.handle.identity().seal.mlkemPublicKey), {
      answer: false,
    });
    expect(await code(vaultEnrol.run(ctx, body(vaultKeys())))).toBe("CONFIRM_REFUSED");
    expect(await ks.counter("cardSeq")).toBe(0);
  });

  it("only the listed fields, with the right lengths", async () => {
    const ks = await keystore();
    const { ctx } = ctxFor(ks, chainWith(ks.handle.identity().seal.mlkemPublicKey));
    const v = vaultKeys();
    expect(await code(vaultEnrol.run(ctx, { ...body(v), kemPublicKey: b64u(rnd(1567)) }))).toBe(
      "BAD_PARAMS",
    );
    expect(await code(vaultEnrol.run(ctx, { ...body(v), devicePublicKey: b64u(rnd(32)) }))).toBe(
      "BAD_PARAMS",
    );
    expect(await code(vaultEnrol.run(ctx, { ...body(v), nonce: b64u(rnd(16)) }))).toBe(
      "BAD_PARAMS",
    );
    expect(vaultEnrol.fields).toEqual(["vaultOrigin", "kemPublicKey", "devicePublicKey", "nonce"]);
  });
});

describe("the wrapped seed is bound to what the vault knows", () => {
  it("another origin, account, nonce, public key or generation cannot open it; nor can another secret key", async () => {
    const ks = await keystore();
    const { ctx } = ctxFor(ks, chainWith(ks.handle.identity().seal.mlkemPublicKey));
    const v = vaultKeys();
    const nonce = rnd(32);
    const out = (await vaultEnrol.run(ctx, body(v, nonce))) as Record<string, string>;
    const wrapped = unb64u(out.wrappedSeed as string, WRAPPED_SEED_BYTES);
    const good = {
      nonce,
      account: ks.handle.address,
      vaultOrigin: ORIGIN,
      kemPublicKey: v.kemPublicKey,
      sealKeyHash: new Uint8Array(Buffer.from(out.sealKeyHash as string, "hex")),
    };
    expect(unwrapSeedForVault(v.kemSecretKey, wrapped, good)).toHaveLength(32);
    const wrong: Array<[string, Partial<typeof good>]> = [
      ["origin", { vaultOrigin: "https://other.example" }],
      ["account", { account: `qor1${"x".repeat(38)}` }],
      ["nonce", { nonce: rnd(32) }],
      ["public key", { kemPublicKey: sealKeysFromSeed(rnd(32)).mlkemPublicKey }],
      ["generation", { sealKeyHash: rnd(32) }],
    ];
    for (const [name, change] of wrong) {
      expect(
        () => unwrapSeedForVault(v.kemSecretKey, wrapped, { ...good, ...change }),
        name,
      ).toThrow(/not for this vault/);
    }
    expect(() =>
      unwrapSeedForVault(sealKeysFromSeed(rnd(32)).mlkemSecretKey, wrapped, good),
    ).toThrow(/not for this vault/);
    const flipped = new Uint8Array(wrapped);
    flipped[1600] = (flipped[1600] ?? 0) ^ 1;
    expect(() => unwrapSeedForVault(v.kemSecretKey, flipped, good)).toThrow(/not for this vault/);
  });
});

describe("the key handle's export for a vault", () => {
  it("returns a copy: wiping it does not touch the keystore; a legacy generation has none", async () => {
    const ks = await keystore();
    const a = ks.handle.exportSealSeedForVault();
    const copy = new Uint8Array(a.seed);
    a.seed.fill(0);
    const b = ks.handle.exportSealSeedForVault();
    expect(Buffer.from(b.seed).equals(Buffer.from(copy))).toBe(true);
    expect(copy.some((x) => x !== 0)).toBe(true);
    const legacy = await keystore(true);
    expect(() => legacy.handle.exportSealSeedForVault()).toThrow(/rotate-kem --fresh/);
  });
});

describe("certify-device for a device without a chat key (sigAlg 0)", () => {
  it("accepts sigAlg 0 with no mlsSigKey; refuses a key with it, and the chat capability without one", async () => {
    const ks = await keystore();
    const { ctx } = ctxFor(ks, chainWith(undefined));
    const base = {
      deviceId: b64u(rnd(16)),
      sigAlg: 0,
      receiptKey: b64u(rnd(2592)),
      capabilities: ["receipts"],
    };
    const ok = (await certifyDevice.run(ctx, base)) as { card: string; hash: string };
    const card = v2.decodeDeviceCard(unb64u(ok.card));
    expect(card.sigAlg).toBe(0);
    expect(card.mlsSigKey).toHaveLength(0);
    expect(await code(certifyDevice.run(ctx, { ...base, mlsSigKey: b64u(rnd(32)) }))).toBe(
      "BAD_PARAMS",
    );
    expect(await code(certifyDevice.run(ctx, { ...base, capabilities: ["chat"] }))).toBe(
      "CARD_INVALID",
    );
  });
});
