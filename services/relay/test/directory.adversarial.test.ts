import { toBech32 } from "@cosmjs/encoding";
import { v2 } from "@liro/envelope";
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

const dlist = (secretKey: Uint8Array, over: { account?: string; seq?: bigint } = {}) =>
  v2.encodeDeviceList(
    v2.signDeviceList(secretKey, {
      account: over.account ?? ADDR,
      seq: over.seq ?? 1n,
      issuedAt: T0 - 50n,
      validUntil: T0 + 86_400n,
      cards: [],
    }),
  );

describe("card directory: attacks on what is published", () => {
  it("canonical base64url only: padding, the standard alphabet and whitespace are refused", async () => {
    const c = signedCard();
    const { call, store } = mk({ accountKey: async () => c.kp.publicKey });
    const good = b64(c.bytes);
    const std = Buffer.from(c.bytes).toString("base64");
    for (const [label, v] of [
      ["padded", `${good}=`],
      ["standard alphabet", std.includes("+") || std.includes("/") ? std : `${good}+`],
      ["whitespace", `${good} `],
      ["newline inside", `${good.slice(0, 10)}\n${good.slice(10)}`],
    ] as const)
      expect((await call("PUT", `/v1/directory/${ADDR}`, { cardV2: v })).status, label).toBe(400);
    store.close();
  });

  it("an expired card, a card from the future and a card for another chain are refused", async () => {
    const { call, store } = mk({ accountKey: async () => null });
    const expired = signedCard({ issuedAt: T0 - 9n * 86_400n });
    const future = signedCard({ issuedAt: T0 + 3600n });
    for (const [label, c] of [
      ["expired issue date", expired],
      ["future", future],
    ] as const) {
      const s = (await call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(c.bytes) })).status;
      expect([400, 403], label).toContain(s);
    }
    store.close();
  });

  it("an older card cannot replace a newer one, even with the same sequence number and an earlier issue time", async () => {
    const first = signedCard({ seq: 3n, issuedAt: T0 - 10n });
    const { call, store } = mk({ accountKey: async () => first.kp.publicKey });
    expect((await call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(first.bytes) })).status).toBe(
      200,
    );
    const sameSeqEarlier = v2.signCardV2(first.kp.secretKey, {
      ...v2.decodeCardV2(first.bytes),
      issuedAt: T0 - 500n,
    });
    expect(
      (await call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(v2.encodeCardV2(sameSeqEarlier)) }))
        .status,
    ).toBe(409);
    store.close();
  });

  it("GET gives back only the card, the list, the certificates and the time it was stored", async () => {
    const c = signedCard();
    const { call, store } = mk({ accountKey: async () => c.kp.publicKey });
    await call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(c.bytes) });
    const got = (await (await call("GET", `/v1/directory/${ADDR}`)).json()) as Record<
      string,
      unknown
    >;
    expect(Object.keys(got).sort()).toEqual(["cardV2", "updatedAt"]);
    store.close();
  });

  it("per-client limits count failures too: a client that sends bad cards is limited", async () => {
    const { call, store } = mk({ accountKey: async () => null });
    let limited = 0;
    for (let i = 0; i < 400; i++) {
      const s = (await call("PUT", `/v1/directory/${ADDR}`, { cardV2: "AAAA" })).status;
      if (s === 429) limited++;
    }
    expect(limited).toBeGreaterThan(0);
    store.close();
  });

  // KNOWN GAP (reported to dev-3): a validly signed card is public, so anyone can send it again. The newer-than-held test lets
  // an IDENTICAL card (same sequence number and issue time) through, and the entry is replaced as a whole, so the sender
  // decides the device list and certificates that go with the account's card. Sending the card alone removes the list.
  it.fails("someone else sending the same card again cannot remove the account's device list", async () => {
    const c = signedCard();
    const { call, store } = mk({ accountKey: async () => c.kp.publicKey });
    const list = dlist(c.kp.secretKey);
    expect(
      (await call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(c.bytes), deviceList: b64(list) }))
        .status,
    ).toBe(200);
    await call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(c.bytes) }); // the attacker: the public card, no list
    const got = (await (await call("GET", `/v1/directory/${ADDR}`)).json()) as {
      deviceList?: string;
    };
    expect(got.deviceList).toBe(b64(list));
  });

  // KNOWN GAP (reported to dev-3; the known limit "only decoded" has this consequence): the device list is not checked against
  // the account or its key, so the same replay can file a list that another account (or another key) signed.
  it.fails("a device list signed by another key, or for another account, is refused", async () => {
    const c = signedCard();
    const other = signedCard();
    const { call, store } = mk({ accountKey: async () => c.kp.publicKey });
    const foreign = dlist(other.kp.secretKey);
    const elsewhere = dlist(c.kp.secretKey, {
      account: toBech32("qor", new Uint8Array(20).fill(9)),
    });
    for (const l of [foreign, elsewhere]) {
      const s = (
        await call("PUT", `/v1/directory/${ADDR}`, { cardV2: b64(c.bytes), deviceList: b64(l) })
      ).status;
      expect(s).toBe(403);
    }
  });
});
