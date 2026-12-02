// dev-tester's probes of the paid-access request mailbox (c3cb5ac). The harness is a copy of paybox.test.ts's.
// `it.fails` marks a known gap: flip it to `it` when it is fixed.
import { createHash, randomBytes } from "node:crypto";
import { toBech32 } from "@cosmjs/encoding";
import { v2 } from "@liro/envelope";
import { ManualClock, solve } from "@liro/service-kit";
import { generatePqcKeypair } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { parseRelayConfig } from "../src/config.js";
import { MemoryMailer } from "../src/mail.js";
import type { OrderLookup, PayOrder } from "../src/paybox.js";
import { createRelay } from "../src/relay.js";
import { RelayStore } from "../src/store.js";

const T0 = 1_800_000_000;
const APP = "https://app.example.eu";
const CHAIN = 9800;
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

interface Payee {
  hex: string;
  qor: string;
  kp: { publicKey: Uint8Array; secretKey: Uint8Array };
}
function payee(): Payee {
  const raw = randomBytes(20);
  return {
    hex: `0x${raw.toString("hex")}`,
    qor: toBech32("qor", raw),
    kp: generatePqcKeypair() as unknown as Payee["kp"],
  };
}
const A = payee();
const B = payee();
const order = () => `0x${randomBytes(32).toString("hex")}`;
const sealed = (n = 16384) => new Uint8Array(randomBytes(n));

function mk(
  o: {
    env?: Record<string, string>;
    orders?: OrderLookup;
    store?: RelayStore;
    keysDown?: boolean;
    noKeys?: boolean;
    clock?: ManualClock;
  } = {},
) {
  const config = parseRelayConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: APP,
    PAY_INBOX: "true",
    PAY_RELAY_ORIGIN: "http://relay.test",
    PAY_POW_BITS: "0",
    PAY_POSTS_PER_HOUR: "10000",
    PAY_FETCH_ATTEMPTS_PER_HOUR: "10000",
    PAY_BOX_FETCHES_PER_HOUR: "10000",
    ...o.env,
  });
  const clock = o.clock ?? new ManualClock(T0);
  const store = o.store ?? new RelayStore(":memory:");
  const keys = new Map([
    [A.qor, A.kp.publicKey],
    [B.qor, B.kp.publicKey],
  ]);
  const r = createRelay(config, {
    clock,
    store,
    mailer: new MemoryMailer(),
    peerAddress: (c) => c.req.header("x-test-peer") ?? "198.51.100.1",
    orders: o.orders,
    ...(o.noKeys
      ? {}
      : {
          accountKeys: {
            accountKey: async (a: string) => {
              if (o.keysDown) throw new Error("rest is down");
              return keys.get(a) ?? null;
            },
          },
        }),
  });
  const call = async (method: string, path: string, body?: unknown, peer?: string) => {
    const res = await r.app.fetch(
      new Request(`http://relay.test${path}`, {
        method,
        headers: {
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...(peer ? { "x-test-peer": peer } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
    const t = await res.text();
    return { status: res.status, json: t ? (JSON.parse(t) as any) : null };
  };
  const post = (
    p: Payee,
    orderId: string,
    bytes: Uint8Array,
    more: Record<string, unknown> = {},
    peer?: string,
  ) =>
    call("POST", "/v1/pay/requests", { payee: p.hex, orderId, sealed: b64(bytes), ...more }, peer);

  const signedBody = (
    p: Payee,
    op: "fetch" | "ack",
    extra: Uint8Array,
    s: { key?: Uint8Array; ts?: number; nonce?: Uint8Array; chain?: number } = {},
  ) => {
    const ts = s.ts ?? clock.now();
    const nonce = s.nonce ?? new Uint8Array(randomBytes(16));
    return {
      payee: p.hex,
      ts,
      nonce: Buffer.from(nonce).toString("hex"),
      sig: b64(
        v2.signPayInboxRequest(
          s.key ?? p.kp.secretKey,
          op,
          BigInt(s.chain ?? CHAIN),
          p.hex,
          BigInt(ts),
          nonce,
          extra,
          "http://relay.test",
        ),
      ),
    };
  };
  const fetchBody = (
    p: Payee,
    q: { limit?: number; consume?: boolean } & Parameters<typeof signedBody>[3] = {},
  ) => ({
    ...signedBody(p, "fetch", v2.payInboxFetchExtra(q.limit ?? 50, q.consume ?? false), q),
    ...(q.limit !== undefined ? { limit: q.limit } : {}),
    ...(q.consume !== undefined ? { consume: q.consume } : {}),
  });
  const fetchBox = (p: Payee, q: Parameters<typeof fetchBody>[1] = {}, peer?: string) =>
    call("POST", "/v1/pay/inbox/fetch", fetchBody(p, q), peer);
  const ackBody = (p: Payee, ids: string[], s: Parameters<typeof signedBody>[3] = {}) => ({
    ...signedBody(
      p,
      "ack",
      v2.payInboxAckExtra(ids.map((i) => new Uint8Array(Buffer.from(i, "hex")))),
      s,
    ),
    itemIds: ids,
  });
  const ack = (p: Payee, ids: string[]) => call("POST", "/v1/pay/inbox/ack", ackBody(p, ids));
  return { r, clock, store, config, call, post, fetchBody, fetchBox, ackBody, ack };
}

describe("what a stranger can do to a buyer", () => {
  // Order ids are public (the escrow announces them). Eight junk items under a buyer's order fill it, and the buyer's own
  // request is refused until the seller's daemon or the 31-day expiry frees a slot. One client's hourly limit is enough.
  it.fails("PB-1: junk filed under somebody's order does not stop the buyer's own request", async () => {
    const paid: OrderLookup = {
      order: async () => ({ paid: true, deliverBy: T0 + 86_400, payee: A.hex }),
    };
    const h = mk({ orders: paid });
    const target = order();
    for (let i = 0; i < 8; i++)
      expect((await h.post(A, target, sealed(1024), {}, "203.0.113.9")).status).toBe(201);
    expect((await h.post(A, target, sealed(), {}, "198.51.100.77")).status).toBe(201);
  });
});

describe("one use of a signed request", () => {
  // The nonce is forgotten when its memory ends, and a timestamp is still accepted at exactly that second.
  it("PB-2: a captured fetch cannot be replayed, not even at the last second its timestamp is valid", async () => {
    const clock = new ManualClock(T0);
    const h = mk({ clock });
    // signed 300 s ahead and first used 300 s before that: the widest the skew allows
    const body = h.fetchBody(A, { ts: T0 + 300 });
    expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(200);
    clock.set(T0 + 600);
    expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(403);
  });
  it("a replay one second before that is refused", async () => {
    const clock = new ManualClock(T0);
    const h = mk({ clock });
    const body = h.fetchBody(A, { ts: T0 + 300 });
    expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(200);
    clock.set(T0 + 599);
    expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(403);
  });
  it("a signature for a fetch does not serve as an ack, and a changed page size or consume flag is refused", async () => {
    const h = mk();
    const f = h.fetchBody(A, { limit: 5, consume: false });
    expect((await h.call("POST", "/v1/pay/inbox/fetch", { ...f, consume: true })).status).toBe(403);
    expect((await h.call("POST", "/v1/pay/inbox/fetch", { ...f, limit: 50 })).status).toBe(403);
    expect(
      (
        await h.call("POST", "/v1/pay/inbox/ack", {
          payee: f.payee,
          ts: f.ts,
          nonce: f.nonce,
          sig: f.sig,
          itemIds: ["ab".repeat(32)],
        })
      ).status,
    ).toBe(403);
  });
  it("another account cannot read or empty a box, whatever it signs", async () => {
    const h = mk();
    await h.post(A, order(), sealed());
    expect((await h.fetchBox(A, { key: B.kp.secretKey })).status).toBe(403);
    expect(
      (await h.call("POST", "/v1/pay/inbox/fetch", { ...h.fetchBody(B, {}), payee: A.hex })).status,
    ).toBe(403);
    expect(((await h.fetchBox(B)).json as { items: unknown[] }).items).toEqual([]);
    expect(((await h.fetchBox(A)).json as { items: unknown[] }).items).toHaveLength(1);
  });
});
