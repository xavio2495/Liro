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

describe("card directory", () => {
  it("answers 404 for an address with no card, the same for any valid address", async () => {
    const { call, store } = mk();
    const res = await call("GET", `/v1/directory/${ADDR}`);
    expect(res.status).toBe(404);
    store.close();
  });

  it("refuses an address that is not a valid lowercase qor1 address before any lookup", async () => {
    const { call, store } = mk();
    for (const bad of [
      "xyz",
      ADDR.toUpperCase(),
      `${ADDR}x`,
      toBech32("cosmos", new Uint8Array(20)),
    ]) {
      expect((await call("GET", `/v1/directory/${encodeURIComponent(bad)}`)).status, bad).toBe(400);
    }
    expect(() => assertAddress(ADDR)).not.toThrow();
    store.close();
  });

  it("does not publish without a way to check the card against the chain", async () => {
    const { call, store } = mk();
    const res = await call("PUT", `/v1/directory/${ADDR}`, { cardV2: "AAAA" });
    expect(res.status).toBe(503);
    store.close();
  });

  it("refuses malformed bodies and cards that are not canonical, before the chain is asked", async () => {
    let asked = 0;
    const { call, store } = mk({
      accountKey: async () => {
        asked++;
        return null;
      },
    });
    for (const body of [
      {},
      { cardV2: 5 },
      { cardV2: "not base64url!" },
      { cardV2: "AAAA", extra: 1 },
      { cardV2: "AAAA", rotationCerts: Array(9).fill("AAAA") },
      { cardV2: "AAAA" }, // decodes as bytes, but is not a card
    ]) {
      expect((await call("PUT", `/v1/directory/${ADDR}`, body)).status, JSON.stringify(body)).toBe(
        400,
      );
    }
    expect(asked).toBe(0);
    store.close();
  });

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

  it("publishes a card the chain's key vouches for, serves it back, and refuses an older one", async () => {
    const first = signedCard({ seq: 2n });
    const { call, store } = mk({ accountKey: async () => first.kp.publicKey });
    const put = await call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(first.bytes) });
    expect(put.status).toBe(200);
    const got = await call("GET", `/v1/directory/${ADDR}`);
    expect(got.status).toBe(200);
    expect(await got.json()).toMatchObject({ cardV2: b64(first.bytes), updatedAt: 1_800_000_000 });
    // an older card (lower seq) cannot roll the newer one back, even when it is validly signed by the same key
    const older = v2.signCardV2(first.kp.secretKey, { ...v2.decodeCardV2(first.bytes), seq: 1n });
    const res = await call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(v2.encodeCardV2(older)) });
    expect(res.status).toBe(409);
    store.close();
  });

  it("refuses a card signed by a key other than the one registered, an account with no key, and a card for another address", async () => {
    const card = signedCard();
    const other = signedCard();
    const a = mk({ accountKey: async () => other.kp.publicKey });
    expect((await a.call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(card.bytes) })).status).toBe(
      403,
    );
    const b = mk({ accountKey: async () => null });
    expect((await b.call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(card.bytes) })).status).toBe(
      403,
    );
    const c = mk({ accountKey: async () => card.kp.publicKey });
    const elsewhere = toBech32("qor", new Uint8Array(20).fill(9));
    expect(
      (await c.call("PUT", `/v1/directory/${elsewhere}`, { cardV2: b64(card.bytes) })).status,
    ).toBe(400);
    const d = mk({
      accountKey: async () => {
        throw new Error("rpc down");
      },
    });
    expect((await d.call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(card.bytes) })).status).toBe(
      503,
    );
    for (const x of [a, b, c, d]) x.store.close();
  });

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

  it("keeps only certificates that lead to the registered key: junk with valid signatures is refused and cannot push real ones out", async () => {
    const card = signedCard();
    const older = generatePqcKeypair() as unknown as Kp;
    const real = cert(older, card.kp as Kp, 1n);
    const { call, store } = mk({ accountKey: async () => card.kp.publicKey });
    const ok = await call("PUT", `/v1/directory/${ADDR}`, {
      cardV2: b64(card.bytes),
      rotationCerts: [b64(real)],
    });
    expect(ok.status).toBe(200);
    // junk: two unrelated keys, both signatures valid, a higher sequence number
    const junk = Array.from({ length: 3 }, (_, i) =>
      b64(
        cert(
          generatePqcKeypair() as unknown as Kp,
          generatePqcKeypair() as unknown as Kp,
          BigInt(100 + i),
        ),
      ),
    );
    const r = await call("PUT", `/v1/directory/${ADDR}`, {
      cardV2: b64(card.bytes),
      rotationCerts: junk,
    });
    expect(r.status).toBe(403);
    // a mix of the real one and junk is refused as a whole
    const mixed = await call("PUT", `/v1/directory/${ADDR}`, {
      cardV2: b64(card.bytes),
      rotationCerts: [b64(real), junk[0] as string],
    });
    expect(mixed.status).toBe(403);
    const got = (await (await call("GET", `/v1/directory/${ADDR}`)).json()) as {
      rotationCerts?: string[];
    };
    expect(got.rotationCerts).toEqual([b64(real)]);
    store.close();
  });
});
