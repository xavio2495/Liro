import { randomBytes } from "node:crypto";
import { toBech32 } from "@cosmjs/encoding";
import { v2 } from "@liro/envelope";
import { ManualClock } from "@liro/service-kit";
import { generatePqcKeypair } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { parseRelayConfig } from "../src/config.js";
import { MemoryMailer } from "../src/mail.js";
import { createRelay } from "../src/relay.js";
import { RelayStore } from "../src/store.js";

const T0 = 1_800_000_000;
const APP = "https://app.example.eu";
const CHAIN = "qorechain-diana";
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");

/** A person: an account with an ML-DSA key and a card the relay holds for it (inserted directly: publishing is tested elsewhere). */
function person() {
  const address = toBech32("qor", randomBytes(20));
  const kp = generatePqcKeypair() as unknown as { publicKey: Uint8Array; secretKey: Uint8Array };
  return { address, kp };
}

function mk(o: { keyFor?: (addr: string) => Uint8Array | null } = {}) {
  const config = parseRelayConfig({ LIRO_PROFILE: "dev", ALLOWED_ORIGINS: APP, NETWORK_ID: CHAIN });
  const clock = new ManualClock(T0);
  const mailer = new MemoryMailer();
  const store = new RelayStore(":memory:");
  const people = new Map<string, ReturnType<typeof person>>();
  const r = createRelay(config, {
    clock,
    mailer,
    store,
    peerAddress: (c) => c.req.header("x-test-peer") ?? "198.51.100.1",
    accountKeys: {
      accountKey: async (a) => (o.keyFor ? o.keyFor(a) : (people.get(a)?.kp.publicKey ?? null)),
    },
  });
  const call = async (
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
  ) => {
    const res = await r.app.fetch(
      new Request(`http://relay.test${path}`, {
        method,
        headers: {
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
    const t = await res.text();
    return { status: res.status, json: t ? (JSON.parse(t) as any) : null };
  };
  return { r, clock, mailer, store, call, people, config };
}

const consentFor = (
  p: ReturnType<typeof person>,
  emailHash: string,
  o: { chainId?: string; expiresAt?: number; account?: string; key?: Uint8Array } = {},
) =>
  b64(
    v2.encodeDirectoryEmailConsent(
      v2.signDirectoryEmailConsent(o.key ?? p.kp.secretKey, {
        emailHash: new Uint8Array(Buffer.from(emailHash, "hex")),
        account: o.account ?? p.address,
        chainId: o.chainId ?? CHAIN,
        issuedAt: BigInt(T0 - 10),
        expiresAt: BigInt(o.expiresAt ?? T0 + 86_400),
      }),
    ),
  );

/** Puts a card row straight into the directory (the entry that a lookup returns). */
function putCard(h: ReturnType<typeof mk>, addr: string) {
  h.store.directoryPut({
    addr,
    card: "CARD",
    deviceList: null,
    rotationCerts: [],
    seq: 1,
    updatedAt: T0,
    expiresAt: T0 + 86_400,
  });
}

async function bind(
  h: ReturnType<typeof mk>,
  p: ReturnType<typeof person>,
  email: string,
  o: { code?: string; consent?: string } = {},
) {
  h.people.set(p.address, p);
  const cfg = await h.call("GET", "/v1/directory/config");
  expect(
    (await h.call("POST", "/v1/directory/email/verify", { email, address: p.address })).status,
  ).toBe(202);
  const code = /(\d{6})/.exec(h.mailer.sent.at(-1)?.text ?? "")?.[1] as string;
  const { createHmac } = await import("node:crypto");
  const hash = createHmac("sha256", cfg.json.emailSalt)
    .update(email.trim().toLowerCase())
    .digest("hex");
  return h.call("POST", "/v1/directory/email/confirm", {
    email,
    address: p.address,
    code: o.code ?? code,
    consent: o.consent ?? consentFor(p, hash),
  });
}

describe("being found by email", () => {
  it("needs the mailbox AND the account's consent, and then finds the card by the hash alone", async () => {
    const h = mk();
    const alice = person();
    putCard(h, alice.address);
    const done = await bind(h, alice, "Alice@Example.org ");
    expect(done.status).toBe(200);
    expect(done.json.emailHash).toMatch(/^[0-9a-f]{64}$/);
    // a client computes the same hash from the public salt, so it can look the person up
    const found = await h.call("GET", `/v1/directory/by-email/${done.json.emailHash}`);
    expect(found.status).toBe(200);
    expect(found.json).toMatchObject({ address: alice.address, cardV2: "CARD" });
    // the index holds no email address, only the keyed hash
    expect(JSON.stringify(h.store.emailIndexGet(done.json.emailHash))).not.toContain("example.org");
  });

  it("is the same 404 for an email nobody opted in, one whose card is gone, and one whose consent ran out", async () => {
    const h = mk();
    const alice = person();
    const done = await bind(h, alice, "alice@example.org"); // no card published
    const hash = done.json.emailHash as string;
    expect((await h.call("GET", `/v1/directory/by-email/${hash}`)).status).toBe(404);
    expect((await h.call("GET", `/v1/directory/by-email/${"0".repeat(64)}`)).status).toBe(404);
    putCard(h, alice.address);
    expect((await h.call("GET", `/v1/directory/by-email/${hash}`)).status).toBe(200);
    h.clock.advance(2 * 86_400); // past the consent and the card
    expect((await h.call("GET", `/v1/directory/by-email/${hash}`)).status).toBe(404);
    expect((await h.call("GET", "/v1/directory/by-email/nothex")).status).toBe(400);
  });

  it("a stranger cannot bind someone else's address to their own email: the account's key must have signed", async () => {
    const h = mk();
    const alice = person();
    const mallory = person();
    putCard(h, alice.address);
    h.people.set(alice.address, alice);
    // mallory proves her own mailbox and signs the consent with HER key for ALICE's address
    const cfg = await h.call("GET", "/v1/directory/config");
    await h.call("POST", "/v1/directory/email/verify", {
      email: "mallory@example.org",
      address: alice.address,
    });
    const code = /(\d{6})/.exec(h.mailer.sent.at(-1)?.text ?? "")?.[1];
    const { createHmac } = await import("node:crypto");
    const hash = createHmac("sha256", cfg.json.emailSalt)
      .update("mallory@example.org")
      .digest("hex");
    const res = await h.call("POST", "/v1/directory/email/confirm", {
      email: "mallory@example.org",
      address: alice.address,
      code,
      consent: consentFor(mallory, hash, { account: alice.address }),
    });
    expect(res.status).toBe(403);
    expect(res.json.error.message).toContain("signature_invalid");
    expect((await h.call("GET", `/v1/directory/by-email/${hash}`)).status).toBe(404);
  });

  it("refuses a wrong code, a consent for another email, another chain or one that has run out, and an account with no key", async () => {
    const h = mk();
    const alice = person();
    putCard(h, alice.address);
    expect((await bind(h, alice, "alice@example.org", { code: "000000" })).status).toBe(400);
    const h2 = mk();
    h2.people.set(alice.address, alice);
    const wrongEmail = await bind(h2, alice, "alice@example.org", {
      consent: consentFor(alice, "ab".repeat(32)),
    });
    expect(wrongEmail.status).toBe(403);
    expect(wrongEmail.json.error.message).toContain("wrong_email");
    const h3 = mk();
    const cfg = (await h3.call("GET", "/v1/directory/config")).json;
    const { createHmac } = await import("node:crypto");
    const hashOf = (e: string) => createHmac("sha256", cfg.emailSalt).update(e).digest("hex");
    h3.people.set(alice.address, alice);
    const wrongChain = await bind(h3, alice, "alice@example.org", {
      consent: consentFor(alice, hashOf("alice@example.org"), { chainId: "qorechain-vladi" }),
    });
    expect(wrongChain.json.error.message).toContain("wrong_chain");
    const h4 = mk();
    h4.people.set(alice.address, alice);
    const expired = await bind(h4, alice, "alice@example.org", {
      consent: consentFor(alice, hashOf("alice@example.org"), { expiresAt: T0 - 1 }),
    });
    expect(expired.json.error.message).toMatch(/expired|malformed/);
    const none = mk({ keyFor: () => null });
    none.people.set(alice.address, alice);
    expect((await bind(none, alice, "alice@example.org")).status).toBe(403);
  });

  it("limits lookups per client, and the mail it sends to prove a mailbox is limited like every other code", async () => {
    const h = mk();
    const hash = "1".repeat(64);
    for (let i = 0; i < 10; i++)
      expect((await h.call("GET", `/v1/directory/by-email/${hash}`)).status).toBe(404);
    expect((await h.call("GET", `/v1/directory/by-email/${hash}`)).status).toBe(429);
    expect(
      (
        await h.call("GET", `/v1/directory/by-email/${hash}`, undefined, {
          "x-test-peer": "203.0.113.50",
        })
      ).status,
    ).toBe(404);
    const alice = person();
    for (let i = 0; i < 3; i++)
      expect(
        (
          await h.call(
            "POST",
            "/v1/directory/email/verify",
            { email: "bob@example.org", address: alice.address },
            { "x-test-peer": "203.0.113.51" },
          )
        ).status,
      ).toBe(202);
    expect(
      (
        await h.call(
          "POST",
          "/v1/directory/email/verify",
          { email: "bob@example.org", address: alice.address },
          { "x-test-peer": "203.0.113.51" },
        )
      ).status,
    ).toBe(429);
  });

  it("takes only exact requests", async () => {
    const h = mk();
    const alice = person();
    for (const bad of [
      { email: "alice@example.org" },
      { email: "not an email", address: alice.address },
      { email: "alice@example.org", address: "qor1xyz" },
      { email: "alice@example.org", address: alice.address, extra: 1 },
    ])
      expect(
        (await h.call("POST", "/v1/directory/email/verify", bad)).status,
        JSON.stringify(bad),
      ).toBe(400);
    expect(
      (
        await h.call("POST", "/v1/directory/email/confirm", {
          email: "alice@example.org",
          address: alice.address,
          code: "12",
          consent: "x",
        })
      ).status,
    ).toBe(400);
  });

  it("can be withdrawn with the mailbox code alone, and says the same whether or not it was listed", async () => {
    const h = mk();
    const alice = person();
    putCard(h, alice.address);
    const done = await bind(h, alice, "alice@example.org");
    const hash = done.json.emailHash as string;
    expect((await h.call("GET", `/v1/directory/by-email/${hash}`)).status).toBe(200);
    // a wrong code withdraws nothing
    await h.call("POST", "/v1/directory/email/verify", {
      email: "alice@example.org",
      address: alice.address,
    });
    expect(
      (
        await h.call("POST", "/v1/directory/email/withdraw", {
          email: "alice@example.org",
          code: "000000",
        })
      ).status,
    ).toBe(400);
    expect((await h.call("GET", `/v1/directory/by-email/${hash}`)).status).toBe(200);
    const code = /(\d{6})/.exec(h.mailer.sent.at(-1)?.text ?? "")?.[1];
    expect(
      (await h.call("POST", "/v1/directory/email/withdraw", { email: "alice@example.org", code }))
        .status,
    ).toBe(200);
    expect((await h.call("GET", `/v1/directory/by-email/${hash}`)).status).toBe(404);
    // an address nobody listed: the same answer
    await h.call("POST", "/v1/directory/email/verify", {
      email: "carol@example.org",
      address: alice.address,
    });
    const c2 = /(\d{6})/.exec(h.mailer.sent.at(-1)?.text ?? "")?.[1];
    expect(
      (
        await h.call("POST", "/v1/directory/email/withdraw", {
          email: "carol@example.org",
          code: c2,
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await h.call("POST", "/v1/directory/email/withdraw", {
          email: "carol@example.org",
          code: "12",
          extra: 1,
        })
      ).status,
    ).toBe(400);
  });
});
