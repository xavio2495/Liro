// dev-4's review probes of the paid-access request mailbox. A test marked `it.fails` pins a gap: it states what should hold and does not
// yet; flip it to `it` when it is fixed. The others pin behaviour as it is, so a change is noticed.
import { createHash, randomBytes } from "node:crypto";
import { toBech32 } from "@cosmjs/encoding";
import { v2 } from "@liro/envelope";
import { ManualClock, solve } from "@liro/service-kit";
import { generatePqcKeypair } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { parseRelayConfig } from "../src/config.js";
import { MemoryMailer } from "../src/mail.js";
import type { OrderLookup } from "../src/paybox.js";
import { createRelay } from "../src/relay.js";
import { RelayStore } from "../src/store.js";

const T0 = 1_800_000_000;
const CHAIN = 9800;
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const order = () => `0x${randomBytes(32).toString("hex")}`;
const sealed = (n = 16_384) => new Uint8Array(randomBytes(n));

const raw = randomBytes(20);
const kp = generatePqcKeypair() as unknown as { publicKey: Uint8Array; secretKey: Uint8Array };
const A = { hex: `0x${raw.toString("hex")}`, qor: toBech32("qor", raw) };

function mk(
  o: {
    env?: Record<string, string>;
    orders?: OrderLookup;
    store?: RelayStore;
    clock?: ManualClock;
  } = {},
) {
  const config = parseRelayConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: "https://app.example.eu",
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
  const r = createRelay(config, {
    clock,
    store,
    mailer: new MemoryMailer(),
    peerAddress: (c) => c.req.header("x-test-peer") ?? "198.51.100.1",
    orders: o.orders,
    accountKeys: { accountKey: async (a: string) => (a === A.qor ? kp.publicKey : null) },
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
  const post = (orderId: string, bytes: Uint8Array, more: object = {}, peer?: string) =>
    call("POST", "/v1/pay/requests", { payee: A.hex, orderId, sealed: b64(bytes), ...more }, peer);
  const signed = (
    op: "fetch" | "ack",
    extra: Uint8Array,
    ts = clock.now(),
    nonce: Uint8Array = sealed(16),
  ) => ({
    payee: A.hex,
    ts,
    nonce: Buffer.from(nonce).toString("hex"),
    sig: b64(
      v2.signPayInboxRequest(
        kp.secretKey,
        op,
        BigInt(CHAIN),
        A.hex,
        BigInt(ts),
        nonce,
        extra,
        "http://relay.test",
      ),
    ),
  });
  const fetchBody = (ts?: number, nonce?: Uint8Array) =>
    signed("fetch", v2.payInboxFetchExtra(50, false), ts, nonce);
  const fetchBox = () => call("POST", "/v1/pay/inbox/fetch", fetchBody());
  const ackBody = (ids: string[], nonce?: Uint8Array) => ({
    ...signed(
      "ack",
      v2.payInboxAckExtra(ids.map((i) => new Uint8Array(Buffer.from(i, "hex")))),
      undefined,
      nonce,
    ),
    itemIds: ids,
  });
  return { r, clock, store, call, post, fetchBody, fetchBox, ackBody };
}

const dbRows = (store: RelayStore) =>
  (
    store as unknown as {
      db: { prepare(q: string): { all(): { box: string; order_id: string }[] } };
    }
  ).db
    .prepare("SELECT box, order_id FROM pay_requests")
    .all();

describe("what a copy of the database tells", () => {
  it("the box of a payee cannot be recomputed from public data", async () => {
    const h = mk();
    await h.post(order(), sealed());
    // payee addresses are public (every offer on chain names one): anyone can compute this without any secret
    const chain = Buffer.alloc(8);
    chain.writeBigUInt64BE(BigInt(CHAIN));
    const guess = createHash("sha256")
      .update(Buffer.concat([Buffer.from("liro/pay/box/v1"), chain, raw]))
      .digest("hex");
    expect(dbRows(h.store).map((r) => r.box)).not.toContain(guess);
  });

  it("holds the public order id in the clear, which on chain names the payer and the offer", async () => {
    const h = mk();
    const id = order();
    await h.post(id, sealed());
    expect(dbRows(h.store).map((r) => r.order_id)).toEqual([id]);
  });
});

describe("one use of a signed request", () => {
  it("is refused a second time at the last second its timestamp is still in range", async () => {
    const h = mk();
    // the daemon's clock is as far ahead as is allowed; the relay sees the request at the earliest moment it can
    const body = h.fetchBody(T0 + 300);
    expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(200);
    h.clock.advance(600);
    expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(403);
  });

  it("is refused a second time one second before and after that moment", async () => {
    for (const wait of [599, 601]) {
      const h = mk();
      const body = h.fetchBody(T0 + 300);
      expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(200);
      h.clock.advance(wait);
      expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(403);
    }
  });

  it("cannot reuse a fetch's nonce for an ack", async () => {
    const h = mk();
    const s = sealed();
    await h.post(order(), s);
    const nonce = sealed(16);
    expect((await h.call("POST", "/v1/pay/inbox/fetch", h.fetchBody(T0, nonce))).status).toBe(200);
    expect((await h.call("POST", "/v1/pay/inbox/ack", h.ackBody([sha(s)], nonce))).status).toBe(
      403,
    );
  });

  it("meant for one relay is not accepted by another relay of the same chain", async () => {
    const one = mk();
    const other = mk({ clock: one.clock, env: { PAY_RELAY_ORIGIN: "http://other.test" } });
    const s = sealed();
    await other.post(order(), s);
    // the first relay is handed an ack; whoever runs it replays it at the second, where it deletes the same item
    const ack = one.ackBody([sha(s)]);
    await one.call("POST", "/v1/pay/inbox/ack", ack);
    expect((await other.call("POST", "/v1/pay/inbox/ack", ack)).status).toBe(403);
  });
});

describe("what a stranger can learn and do", () => {
  it("can count the requests waiting under an order by filling it (and thereby blocks the order)", async () => {
    const h = mk();
    const id = order();
    await h.post(id, sealed()); // the buyer's own request
    let accepted = 0;
    while ((await h.post(id, sealed(), {}, "203.0.113.50")).status === 201) accepted++;
    expect(accepted).toBe(7); // 8 places, so exactly one was taken: a request had been sent
  });

  it("can fill the whole store without a chain check, and then nobody's request is taken", async () => {
    const h = mk({ env: { PAY_MAX_TOTAL_MB: "1" } });
    const junkPayee = `0x${"11".repeat(20)}`;
    let status = 201;
    while (status === 201)
      status = (
        await h.call("POST", "/v1/pay/requests", {
          payee: junkPayee,
          orderId: order(),
          sealed: b64(sealed(32_768)),
        })
      ).status;
    expect(status).toBe(503);
    expect((await h.post(order(), sealed(32_768), {}, "203.0.113.60")).status).toBe(503);
    h.clock.advance(30 * 86_400); // and it stays that way for the whole TTL
    expect((await h.post(order(), sealed(32_768), {}, "203.0.113.61")).status).toBe(503);
  });

  it("cannot make the relay read the chain again and again with one solved challenge", async () => {
    let reads = 0;
    const h = mk({
      env: { PAY_POW_BITS: "8" },
      orders: {
        order: async () => {
          reads++;
          return null;
        },
      },
    });
    const c = (await h.call("GET", "/v1/pay/pow")).json;
    const pow = { challenge: c.challenge, x: solve(c.challenge, c.difficulty) };
    for (let i = 0; i < 5; i++) await h.post(order(), sealed(), { pow }, `203.0.113.${i + 1}`);
    expect(reads).toBe(1);
  });

  it("cannot use a spent proof of work again after the relay restarts", async () => {
    const env = { PAY_POW_BITS: "8" };
    const h = mk({ env });
    const c = (await h.call("GET", "/v1/pay/pow")).json;
    const pow = { challenge: c.challenge, x: solve(c.challenge, c.difficulty) };
    expect((await h.post(order(), sealed(), { pow })).status).toBe(201);
    const restarted = mk({ env, store: h.store, clock: h.clock });
    expect((await restarted.post(order(), sealed(), { pow })).status).toBe(429);
  });
});

describe("collecting", () => {
  it("shows nothing past the first page until the payee acks or consumes what is before it", async () => {
    const h = mk();
    for (let i = 0; i < 51; i++) await h.post(order(), sealed(1024));
    const a = (await h.fetchBox()).json;
    const b = (await h.fetchBox()).json;
    expect(a.items).toHaveLength(50);
    expect(a.more).toBe(true);
    expect(b.items.map((i: any) => i.itemId)).toEqual(a.items.map((i: any) => i.itemId));
  });

  it("an ack by hash removes the same bytes under every order of the box", async () => {
    const h = mk();
    const s = sealed();
    await h.post(order(), s);
    await h.post(order(), s);
    expect((await h.call("POST", "/v1/pay/inbox/ack", h.ackBody([sha(s)]))).json).toEqual({
      deleted: 2,
    });
  });
});
