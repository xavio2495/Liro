import { toBech32 } from "@cosmjs/encoding";
import { mldsaKeyFingerprint, v2 } from "@liro/envelope";
import { ManualClock } from "@liro/service-kit";
import { generatePqcKeypair } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { parseRelayConfig } from "../src/config.js";
import { type AccountKeys, assertAddress } from "../src/directory.js";
import { MemoryMailer } from "../src/mail.js";
import { createRelay } from "../src/relay.js";
import { RelayStore } from "../src/store.js";

const ADDR = toBech32("qor", new Uint8Array(20).fill(7));
const mk = (keys?: AccountKeys) => {
  const config = parseRelayConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: "https://app.example.eu",
    GATEWAY_WEBHOOK_SECRET: "w".repeat(40),
  });
  const store = new RelayStore(":memory:");
  const r = createRelay(config, {
    clock: new ManualClock(1_800_000_000),
    mailer: new MemoryMailer(),
    store,
    accountKeys: keys,
    peerAddress: () => "198.51.100.1",
  });
  const call = (method: string, path: string, body?: unknown) =>
    r.app.fetch(
      new Request(`http://relay.test${path}`, {
        method,
        headers: body === undefined ? {} : { "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
  return { call, store };
};

describe("card directory: rotation certificate chains", () => {
  // A real signed card: built by hand (the text format is the SDK's six canonical lines) and signed with a fresh ML-DSA key.
  const T0 = 1_800_000_000n;
  const hex = (b: number) => b.toString(16).padStart(2, "0").repeat(32);
  function signedCard(
    over: { seq?: bigint; issuedAt?: bigint; key?: { secretKey: Uint8Array } } = {},
  ) {
    const kp = generatePqcKeypair() as unknown as { publicKey: Uint8Array; secretKey: Uint8Array };
    const text = [
      "QoreSeal recipient card v1",
      "Chain ID: qorechain-diana",
      `Address: ${ADDR}`,
      `ML-KEM-1024 key SHA3-256: ${hex(0x11)}`,
      `X25519 key: ${hex(0x22)}`,
      "Issued at: 2026-12-01T00:00:00Z",
    ].join("\n");
    const card = v2.signCardV2((over.key ?? kp).secretKey, {
      account: ADDR,
      chainId: "qorechain-diana",
      evmChainId: 9800,
      cardText: text,
      kemKeyId: new Uint8Array(32).fill(0x11),
      kemRegisteredHeight: 5n,
      issuedAt: over.issuedAt ?? T0 - 100n,
      expiresAt: T0 + 7n * 86_400n,
      seq: over.seq ?? 1n,
      displayName: "Alice",
    });
    return { kp, bytes: v2.encodeCardV2(card) };
  }
  const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");

  type Kp = { publicKey: Uint8Array; secretKey: Uint8Array };
  const fpOf = (k: Uint8Array) =>
    new Uint8Array(Buffer.from(mldsaKeyFingerprint(k).replace(/^0x/, ""), "hex"));
  const cert = (oldKp: Kp, newKp: Kp, seq: bigint) =>
    v2.encodeRotationCert(
      v2.signRotationCert(oldKp.secretKey, newKp.secretKey, {
        account: ADDR,
        oldKeyFp: fpOf(oldKp.publicKey),
        oldKey: oldKp.publicKey,
        newKeyFp: fpOf(newKp.publicKey),
        newKey: newKp.publicKey,
        effectiveTime: 1_799_000_000n,
        reason: 1,
        rotationSeq: seq,
        rotationTxHash: new Uint8Array(32).fill(3),
        rotationHeight: 10n,
      }),
    );

  it("the real chain old -> mid -> registered is kept in order, newest first", async () => {
    const card = signedCard();
    const k0 = generatePqcKeypair() as unknown as Kp;
    const k1 = generatePqcKeypair() as unknown as Kp;
    const c1 = cert(k0, k1, 1n);
    const c2 = cert(k1, card.kp as Kp, 2n);
    const { call, store } = mk({ accountKey: async () => card.kp.publicKey });
    const r = await call("PUT", `/v1/directory/${ADDR}`, {
      cardV2: b64(card.bytes),
      rotationCerts: [b64(c1), b64(c2)],
    });
    expect(r.status).toBe(200);
    const got = (await (await call("GET", `/v1/directory/${ADDR}`)).json()) as {
      rotationCerts?: string[];
    };
    expect(got.rotationCerts).toEqual([b64(c2), b64(c1)]);
    store.close();
  });

  it("a certificate to a key that was never the account's is refused, and a lone old->mid link with no path to the registered key is refused", async () => {
    const card = signedCard();
    const k0 = generatePqcKeypair() as unknown as Kp;
    const k1 = generatePqcKeypair() as unknown as Kp;
    const { call, store } = mk({ accountKey: async () => card.kp.publicKey });
    expect(
      (
        await call("PUT", `/v1/directory/${ADDR}`, {
          cardV2: b64(card.bytes),
          rotationCerts: [b64(cert(k0, k1, 1n))],
        })
      ).status,
    ).toBe(403);
    store.close();
  });

  // A retired key can still be extended backwards ("ka -> retired"), but sequence numbers fall as the chain goes back, so
  // such junk ranks below the real certificates and the cap of 8 removes it first: it cannot push a real one out.
  it("a chain of junk links hanging from a retired key cannot push the real certificates out", async () => {
    const card = signedCard();
    const retired = generatePqcKeypair() as unknown as Kp;
    const real = cert(retired, card.kp as Kp, 5n);
    const { call, store } = mk({ accountKey: async () => card.kp.publicKey });
    expect(
      (
        await call("PUT", `/v1/directory/${ADDR}`, {
          cardV2: b64(card.bytes),
          rotationCerts: [b64(real)],
        })
      ).status,
    ).toBe(200);
    let next: Kp = retired; // the attacker holds the retired key
    for (let round = 0; round < 3; round++) {
      const batch: string[] = [];
      for (let i = 0; i < 3; i++) {
        const fresh = generatePqcKeypair() as unknown as Kp;
        batch.push(
          b64(cert(fresh, next, BigInt(4 - (round * 3 + i) < 0 ? 0 : 4 - (round * 3 + i)))),
        );
        next = fresh;
      }
      await call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(card.bytes), rotationCerts: batch });
    }
    const got = (await (await call("GET", `/v1/directory/${ADDR}`)).json()) as {
      rotationCerts?: string[];
    };
    expect(got.rotationCerts).toContain(b64(real));
    store.close();
  });
});
