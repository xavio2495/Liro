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

describe("email addresses that reach the same mailbox", () => {
  // GDE-1: the limits on codes mailed to one address (per hour, per day) are keyed by the exact string. An address with a
  // `+tag` is delivered to the same mailbox, so victim+1@, victim+2@ ... are each a fresh budget: the per-address limit that
  // is meant to stop many clients mailing codes to one person does not hold against plus-addressing, and a victim gets as many
  // "your Liro code" mails as there are tags.
  it("codes mailed to one mailbox are limited together across its +tags", async () => {
    const h = mk();
    let sent = 0;
    for (let i = 0; i < 20; i++) {
      const r = await h.call(
        "POST",
        "/v1/directory/email/verify",
        { email: `victim+${i}@example.org`, address: toBech32("qor", randomBytes(20)) },
        { "x-test-peer": `2001:db8:${i.toString(16)}::1` },
      );
      if (r.status === 202) sent++;
    }
    // CODES_PER_TARGET_PER_DAY defaults to 6
    expect(sent).toBeLessThanOrEqual(6);
    expect(h.mailer.sent.length).toBeLessThanOrEqual(6);
  });

  it("upper case, a stray space and a trailing dot-less variant are the same address, and odd characters are refused", async () => {
    const h = mk();
    expect(h.r.directory.emailHashOf("Alice@Example.COM ")).toBe(
      h.r.directory.emailHashOf("alice@example.com"),
    );
    for (const bad of [
      "alice@exämple.com",
      "ａlice@example.com",
      "alice@example.com\nBcc: x@y.z",
      "a lice@example.com",
      "alice@@example.com",
      "alice@example",
      `${"a".repeat(65)}@example.com`,
    ]) {
      const r = await h.call("POST", "/v1/directory/email/verify", {
        email: bad,
        address: toBech32("qor", randomBytes(20)),
      });
      expect(r.status, bad).toBe(400);
    }
    expect(h.mailer.sent).toHaveLength(0);
  });
});

describe("withdrawing from the email index", () => {
  const withdraw = async (h: ReturnType<typeof mk>, email: string, address: string) => {
    await h.call("POST", "/v1/directory/email/verify", { email, address });
    const code = /(\d{6})/.exec(h.mailer.sent.at(-1)?.text ?? "")?.[1] as string;
    return h.call("POST", "/v1/directory/email/withdraw", { email, code });
  };

  it("takes the listing out with the mailbox code, says the same for one never listed, and needs a right code", async () => {
    const h = mk();
    const alice = person();
    putCard(h, alice.address);
    const done = await bind(h, alice, "alice@example.org");
    expect((await h.call("GET", `/v1/directory/by-email/${done.json.emailHash}`)).status).toBe(200);
    const wrong = await h.call("POST", "/v1/directory/email/withdraw", {
      email: "alice@example.org",
      code: "000000",
    });
    expect(wrong.status).toBe(400);
    expect((await h.call("GET", `/v1/directory/by-email/${done.json.emailHash}`)).status).toBe(200);
    const ok = await withdraw(h, "alice@example.org", alice.address);
    expect(ok.status).toBe(200);
    expect((await h.call("GET", `/v1/directory/by-email/${done.json.emailHash}`)).status).toBe(404);
    const never = await withdraw(h, "nobody@example.org", alice.address);
    expect(never.status).toBe(200);
    expect(never.json).toEqual(ok.json);
  });

  // GDE-2: opting out removes the listing under the spelling that was typed. The same mailbox can be listed under other
  // spellings (a +tag, dots in a Gmail address): each is its own hash, and each stays findable after the person has withdrawn.
  it.fails("withdrawing a mailbox removes its listings under every spelling", async () => {
    const h = mk();
    const alice = person();
    putCard(h, alice.address);
    const done = await bind(h, alice, "a.b+shop@gmail.com");
    expect(done.status).toBe(200);
    const out = await withdraw(h, "ab@gmail.com", alice.address);
    expect(out.status).toBe(200);
    expect((await h.call("GET", `/v1/directory/by-email/${done.json.emailHash}`)).status).toBe(404);
  });
});
