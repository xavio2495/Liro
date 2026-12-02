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

describe("email addresses that reach the same mailbox", () => {
  // GDE-1: the limits on codes mailed to one address (per hour, per day) are keyed by the exact string. An address with a
  // `+tag` is delivered to the same mailbox, so victim+1@, victim+2@ ... are each a fresh budget: the per-address limit that
  // is meant to stop many clients mailing codes to one person does not hold against plus-addressing, and a victim gets as many
  // "your Liro code" mails as there are tags.
  it.fails("codes mailed to one mailbox are limited together across its +tags", async () => {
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
