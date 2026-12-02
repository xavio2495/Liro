// The paid-access request mailbox: sealed bytes in (anyone, with work and limits), out only to the payee (its own signature).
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

describe("the mailbox: leaving a request and collecting it", () => {
  it("says what it asks of a client", async () => {
    const h = mk({ env: { PAY_POW_BITS: "12" } });
    const c = await h.call("GET", "/v1/pay/config");
    expect(c.json).toEqual({
      chainId: CHAIN,
      relay: "http://relay.test",
      maxItemBytes: 32768,
      ttlSeconds: 31 * 86400,
      powBits: 12,
      checksChain: false,
    });
  });

  it("is off unless switched on, and cannot be switched on in production yet", () => {
    const dev = { LIRO_PROFILE: "dev", ALLOWED_ORIGINS: APP };
    expect(parseRelayConfig(dev).pay.enabled).toBe(false);
    const on = { ...dev, PAY_INBOX: "true", PAY_RELAY_ORIGIN: "https://relay.example" };
    expect(parseRelayConfig(on).pay.enabled).toBe(true);
    expect(() => parseRelayConfig({ ...dev, PAY_INBOX: "true" })).toThrow(/PAY_RELAY_ORIGIN/);
    for (const bad of ["https://relay.example/", "https://Relay.example", "relay.example"])
      expect(() => parseRelayConfig({ ...on, PAY_RELAY_ORIGIN: bad })).toThrow(/PAY_RELAY_ORIGIN/);
    const prod = {
      ALLOWED_ORIGINS: APP,
      RELAY_SECRET: "r".repeat(40),
      DIRECTORY_EMAIL_SALT: "s",
      ALLOW_FILE_MAILER: "true",
      REQUIRE_ANCHORED_LINKS: "false",
    };
    expect(parseRelayConfig(prod).pay.enabled).toBe(false);
    expect(() => parseRelayConfig({ ...prod, PAY_INBOX: "true" })).toThrow(/PAY_INBOX/);
  });

  it("does not exist without a way to read account keys, or when switched off", async () => {
    for (const h of [mk({ noKeys: true }), mk({ env: { PAY_INBOX: "false" } })]) {
      expect((await h.call("GET", "/v1/pay/config")).status).toBe(404);
      expect((await h.post(A, order(), sealed())).status).toBe(404);
    }
  });

  it("hands the payee exactly the bytes that were left, with their hash", async () => {
    const h = mk();
    const id = order();
    const s = sealed();
    const p = await h.post(A, id, s);
    expect(p.status).toBe(201);
    expect(p.json).toEqual({ expiresAt: T0 + 31 * 86400 });
    const f = await h.fetchBox(A);
    expect(f.status).toBe(200);
    expect(f.json).toEqual({
      items: [{ orderId: id, sealed: b64(s), itemId: sha(s), at: T0 }],
      more: false,
    });
  });

  it("keeps items after a fetch until the payee acks them, one item at a time", async () => {
    const h = mk();
    const id = order();
    const real = sealed();
    const junk = sealed();
    await h.post(A, id, junk);
    await h.post(A, id, real);
    expect((await h.fetchBox(A)).json.items).toHaveLength(2);
    expect((await h.fetchBox(A)).json.items).toHaveLength(2);
    expect((await h.ack(A, [sha(junk)])).json).toEqual({ deleted: 1 });
    const left = (await h.fetchBox(A)).json.items;
    expect(left.map((i: any) => i.itemId)).toEqual([sha(real)]);
    expect((await h.ack(A, [sha(junk)])).json).toEqual({ deleted: 0 });
  });

  it("deletes in the same call when the payee asks for it", async () => {
    const h = mk();
    await h.post(A, order(), sealed());
    expect((await h.fetchBox(A, { consume: true })).json.items).toHaveLength(1);
    expect((await h.fetchBox(A)).json.items).toHaveLength(0);
  });

  it("pages oldest first and says that there is more; consume removes only what it returned", async () => {
    const h = mk();
    const made: string[] = [];
    for (let i = 0; i < 5; i++) {
      const s = sealed(2000);
      made.push(sha(s));
      await h.post(A, order(), s);
      h.clock.advance(1);
    }
    const f = await h.fetchBox(A, { limit: 2, consume: true });
    expect(f.json.items.map((i: any) => i.itemId)).toEqual(made.slice(0, 2));
    expect(f.json.more).toBe(true);
    const g = await h.fetchBox(A);
    expect(g.json.items.map((i: any) => i.itemId)).toEqual(made.slice(2));
    expect(g.json.more).toBe(false);
  });

  it("answers at most 1 MiB of requests at once", async () => {
    const h = mk();
    for (let o = 0; o < 5; o++) {
      const id = order();
      for (let i = 0; i < 8; i++) expect((await h.post(A, id, sealed(32768))).status).toBe(201);
    }
    const f = await h.fetchBox(A);
    expect(f.json.items).toHaveLength(32);
    expect(f.json.more).toBe(true);
  });

  it("keeps payees apart: another payee sees nothing of it and cannot delete it", async () => {
    const h = mk();
    const s = sealed();
    await h.post(A, order(), s);
    expect((await h.fetchBox(B)).json.items).toEqual([]);
    expect((await h.ack(B, [sha(s)])).json).toEqual({ deleted: 0 });
    expect((await h.fetchBox(A)).json.items).toHaveLength(1);
  });

  it("stores no payee address: the box is a hash of it", async () => {
    const h = mk();
    await h.post(A, order(), sealed());
    await h.fetchBox(A);
    const db = (h.store as unknown as { db: { prepare(q: string): { all(): unknown[] } } }).db;
    const dump = JSON.stringify([
      db.prepare("SELECT box, order_id, item_id FROM pay_requests").all(),
      db.prepare("SELECT box, nonce FROM pay_nonces").all(),
    ]);
    expect(dump).not.toContain(A.hex.slice(2));
    expect(dump).not.toContain(A.qor);
  });
});

describe("only the payee takes items out", () => {
  it("refuses another key, an unregistered payee and a signature for another chain, all with the same answer", async () => {
    const h = mk();
    await h.post(A, order(), sealed());
    const wrongKey = await h.fetchBox(A, { key: B.kp.secretKey });
    const stranger = await h.fetchBox(payee());
    const otherChain = await h.fetchBox(A, { chain: 9801 });
    for (const r of [wrongKey, stranger, otherChain]) expect(r.status).toBe(403);
    expect(stranger.json).toEqual(wrongKey.json);
    expect(otherChain.json).toEqual(wrongKey.json);
  });

  it("refuses a body that differs from what was signed", async () => {
    const h = mk();
    const s = sealed();
    await h.post(A, order(), s);
    const signedPage = h.fetchBody(A, { limit: 10 });
    expect((await h.call("POST", "/v1/pay/inbox/fetch", { ...signedPage, limit: 11 })).status).toBe(
      403,
    );
    expect(
      (await h.call("POST", "/v1/pay/inbox/fetch", { ...signedPage, consume: true })).status,
    ).toBe(403);
    expect(
      (await h.call("POST", "/v1/pay/inbox/fetch", { ...signedPage, payee: B.hex })).status,
    ).toBe(403);
    const a = h.ackBody(A, [sha(s)]);
    expect(
      (await h.call("POST", "/v1/pay/inbox/ack", { ...a, itemIds: [sha(sealed())] })).status,
    ).toBe(403);
    // a fetch signature is no ack
    const f = h.fetchBody(A);
    expect(
      (
        await h.call("POST", "/v1/pay/inbox/ack", {
          payee: f.payee,
          ts: f.ts,
          nonce: f.nonce,
          sig: f.sig,
          itemIds: [sha(s)],
        })
      ).status,
    ).toBe(403);
    expect((await h.fetchBox(A)).json.items).toHaveLength(1);
  });

  it("refuses an old or future timestamp and a second use of a request, also after a restart", async () => {
    const h = mk();
    expect((await h.fetchBox(A, { ts: T0 - 301 })).status).toBe(403);
    expect((await h.fetchBox(A, { ts: T0 + 301 })).status).toBe(403);
    expect((await h.fetchBox(A, { ts: T0 - 300 })).status).toBe(200);
    const body = h.fetchBody(A);
    expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(200);
    expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(403);
    const restarted = mk({ store: h.store, clock: h.clock });
    expect((await restarted.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(403);
  });

  it("answers 503 when the chain cannot be read", async () => {
    const h = mk({ keysDown: true });
    expect((await h.fetchBox(A)).status).toBe(503);
  });
});

describe("what a post must look like", () => {
  it("takes 1 KiB to 32 KiB, canonical base64url, a 0x order id and a lowercase payee", async () => {
    const h = mk();
    expect((await h.post(A, order(), sealed(1024))).status).toBe(201);
    expect((await h.post(A, order(), sealed(32768))).status).toBe(201);
    expect((await h.post(A, order(), sealed(1023))).status).toBe(400);
    expect((await h.post(A, order(), sealed(32769))).status).toBe(400);
    const ok = { payee: A.hex, orderId: order(), sealed: b64(sealed()) };
    for (const bad of [
      { ...ok, sealed: `${ok.sealed}=` },
      { ...ok, orderId: ok.orderId.slice(2) },
      { ...ok, orderId: ok.orderId.toUpperCase() },
      { ...ok, payee: A.hex.toUpperCase() },
      { ...ok, payee: A.qor },
      { ...ok, note: "hi" },
      { ...ok, chainId: 9801 },
    ])
      expect((await h.call("POST", "/v1/pay/requests", bad)).status).toBe(400);
    expect((await h.call("POST", "/v1/pay/requests", { ...ok, chainId: CHAIN })).status).toBe(201);
  });

  it("keeps at most 8 requests for one order; the same bytes again are not counted", async () => {
    const h = mk();
    const id = order();
    const first = sealed();
    expect((await h.post(A, id, first)).status).toBe(201);
    for (let i = 1; i < 8; i++) expect((await h.post(A, id, sealed())).status).toBe(201);
    const full = await h.post(A, id, sealed());
    expect(full.status).toBe(409);
    expect(full.json.error.message).toContain("ORDER_FULL");
    expect((await h.post(A, id, first)).status).toBe(201);
    expect((await h.fetchBox(A)).json.items).toHaveLength(8);
    expect((await h.post(A, order(), sealed())).status).toBe(201);
  });

  it("limits one payee's box and the whole store", async () => {
    const h = mk();
    for (let o = 0; o < 32; o++) {
      const id = order();
      for (let i = 0; i < 8; i++) await h.post(A, id, sealed(32768));
    }
    expect((await h.post(A, order(), sealed(32768))).status).toBe(429);
    expect((await h.post(B, order(), sealed(32768))).status).toBe(201);
    const small = mk({ env: { PAY_MAX_TOTAL_MB: "1" } });
    let last = 201;
    for (let i = 0; i < 40 && last === 201; i++)
      last = (await small.post(A, order(), sealed(32768))).status;
    expect(last).toBe(503);
  });

  it("forgets a request after its time", async () => {
    const h = mk({ env: { PAY_TTL_DAYS: "1" } });
    await h.post(A, order(), sealed());
    h.clock.advance(86400);
    expect((await h.fetchBox(A)).json.items).toEqual([]);
  });
});

describe("work and limits", () => {
  const work = async (h: ReturnType<typeof mk>) => {
    const c = (await h.call("GET", "/v1/pay/pow")).json;
    return { challenge: c.challenge as string, x: solve(c.challenge, c.difficulty) };
  };

  it("asks for proof of work on every post, once per challenge", async () => {
    const h = mk({ env: { PAY_POW_BITS: "8" } });
    const none = await h.post(A, order(), sealed());
    expect(none.status).toBe(429);
    expect(none.json.error.code).toBe("POW_REQUIRED");
    const pow = await work(h);
    expect((await h.post(A, order(), sealed(), { pow })).status).toBe(201);
    expect((await h.post(A, order(), sealed(), { pow })).status).toBe(429);
  });

  it("does not spend the work of a post it refuses", async () => {
    const h = mk({ env: { PAY_POW_BITS: "8" } });
    const id = order();
    for (let i = 0; i < 8; i++) await h.post(A, id, sealed(), { pow: await work(h) });
    const pow = await work(h);
    expect((await h.post(A, id, sealed(), { pow })).status).toBe(409);
    expect((await h.post(A, order(), sealed(), { pow })).status).toBe(201);
  });

  it("needs the work to be there in production", () => {
    expect(() =>
      parseRelayConfig({
        ALLOWED_ORIGINS: APP,
        PAY_POW_BITS: "0",
        RELAY_SECRET: "r".repeat(40),
        DIRECTORY_EMAIL_SALT: "s",
        ALLOW_FILE_MAILER: "true",
        REQUIRE_ANCHORED_LINKS: "false",
      }),
    ).toThrow(/PAY_POW_BITS/);
  });

  it("limits posts per client", async () => {
    const h = mk({ env: { PAY_POSTS_PER_HOUR: "3" } });
    for (let i = 0; i < 3; i++) expect((await h.post(A, order(), sealed())).status).toBe(201);
    expect((await h.post(A, order(), sealed())).status).toBe(429);
    expect((await h.post(A, order(), sealed(), {}, "203.0.113.9")).status).toBe(201);
    h.clock.advance(3600);
    expect((await h.post(A, order(), sealed())).status).toBe(201);
  });

  it("counts failed attempts against the client, never against the payee's box", async () => {
    const h = mk({ env: { PAY_FETCH_ATTEMPTS_PER_HOUR: "5", PAY_BOX_FETCHES_PER_HOUR: "2" } });
    for (let i = 0; i < 5; i++)
      expect((await h.fetchBox(A, { key: B.kp.secretKey }, "203.0.113.7")).status).toBe(403);
    expect((await h.fetchBox(A, { key: B.kp.secretKey }, "203.0.113.7")).status).toBe(429);
    expect((await h.fetchBox(A)).status).toBe(200);
    expect((await h.fetchBox(A)).status).toBe(200);
    expect((await h.fetchBox(A)).status).toBe(429);
  });
});

describe("with the check against the chain", () => {
  const world = (over: Partial<PayOrder> = {}, down = false) => {
    const known = new Map<string, PayOrder>();
    const id = order();
    known.set(id, { paid: true, deliverBy: T0 + 5000, payee: A.hex, ...over });
    const orders: OrderLookup = {
      order: async (o) => {
        if (down) throw new Error("rpc");
        return known.get(o) ?? null;
      },
    };
    return { id, orders, known };
  };

  it("takes a request only for an open, paid order of that payee, and keeps it no longer than the order allows", async () => {
    const w = world();
    const h = mk({ orders: w.orders });
    expect((await h.call("GET", "/v1/pay/config")).json.checksChain).toBe(true);
    const p = await h.post(A, w.id, sealed());
    expect(p.status).toBe(201);
    expect(p.json).toEqual({ expiresAt: T0 + 5000 + 3600 });
    expect((await h.post(A, order(), sealed())).status).toBe(403);
    expect((await h.post(B, w.id, sealed())).status).toBe(403);
  });

  it("refuses an unpaid or expired order", async () => {
    for (const over of [{ paid: false }, { deliverBy: T0 }]) {
      const w = world(over);
      expect((await mk({ orders: w.orders }).post(A, w.id, sealed())).status).toBe(403);
    }
  });

  it("accepts nothing unchecked when the chain cannot be read", async () => {
    const w = world({}, true);
    const h = mk({ orders: w.orders });
    expect((await h.post(A, w.id, sealed())).status).toBe(503);
    expect((await h.fetchBox(A)).json.items).toEqual([]);
  });

  it("lets one solved challenge file one request even when two posts race through the chain read", async () => {
    const w = world();
    const h = mk({ orders: w.orders, env: { PAY_POW_BITS: "8" } });
    const c = (await h.call("GET", "/v1/pay/pow")).json;
    const pow = { challenge: c.challenge, x: solve(c.challenge, c.difficulty) };
    const [x, y] = await Promise.all([
      h.post(A, w.id, sealed(), { pow }),
      h.post(A, w.id, sealed(), { pow }),
    ]);
    expect([x.status, y.status].sort()).toEqual([201, 429]);
  });
});

describe("hardening after review", () => {
  it("keeps a used nonce through the last second its timestamp is still in range", async () => {
    const h = mk();
    const body = h.fetchBody(A, { ts: T0 + 300 });
    expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(200);
    h.clock.advance(600);
    expect((await h.call("POST", "/v1/pay/inbox/fetch", body)).status).toBe(403);
  });

  it("files a payee under a key only the relay can compute", async () => {
    const h = mk();
    await h.post(A, order(), sealed());
    const chain = Buffer.alloc(8);
    chain.writeBigUInt64BE(BigInt(CHAIN));
    const raw = Buffer.from(A.hex.slice(2), "hex");
    const guesses = [
      sha(Buffer.concat([Buffer.from("liro/pay/box/v1"), chain, raw])),
      sha(Buffer.concat([chain, raw])),
    ];
    const db = (h.store as unknown as { db: { prepare(q: string): { all(): { box: string }[] } } })
      .db;
    for (const r of db.prepare("SELECT box FROM pay_requests").all())
      expect(guesses).not.toContain(r.box);
    // and another relay secret files the same payee elsewhere
    const other = mk({ env: { RELAY_SECRET: "q".repeat(40) } });
    await other.post(A, order(), sealed());
    const theirs = (
      other.store as unknown as { db: { prepare(q: string): { all(): { box: string }[] } } }
    ).db
      .prepare("SELECT box FROM pay_requests")
      .all();
    expect(theirs[0]?.box).not.toBe(db.prepare("SELECT box FROM pay_requests").all()[0]?.box);
  });

  it("buys one chain read with one solved challenge, and a restart does not forget it", async () => {
    let reads = 0;
    const orders: OrderLookup = {
      order: async () => {
        reads++;
        return null;
      },
    };
    const env = { PAY_POW_BITS: "8" };
    const h = mk({ env, orders });
    const c = (await h.call("GET", "/v1/pay/pow")).json;
    const pow = { challenge: c.challenge, x: solve(c.challenge, c.difficulty) };
    expect((await h.post(A, order(), sealed(), { pow })).status).toBe(403);
    expect((await h.post(A, order(), sealed(), { pow })).status).toBe(429);
    const restarted = mk({ env, orders, store: h.store, clock: h.clock });
    expect((await restarted.post(A, order(), sealed(), { pow })).status).toBe(429);
    expect(reads).toBe(1);
  });

  it("gives the work back when the chain cannot be read", async () => {
    let down = true;
    const id = order();
    const orders: OrderLookup = {
      order: async () => {
        if (down) throw new Error("rpc");
        return { paid: true, deliverBy: T0 + 5000, payee: A.hex };
      },
    };
    const h = mk({ env: { PAY_POW_BITS: "8" }, orders });
    const c = (await h.call("GET", "/v1/pay/pow")).json;
    const pow = { challenge: c.challenge, x: solve(c.challenge, c.difficulty) };
    expect((await h.post(A, id, sealed(), { pow })).status).toBe(503);
    down = false;
    expect((await h.post(A, id, sealed(), { pow })).status).toBe(201);
    expect((await h.post(A, id, sealed(), { pow })).status).toBe(429);
  });
});

describe("a post that cannot be filed costs no chain read", () => {
  it("for a full order, and for bytes already held", async () => {
    let reads = 0;
    const id = order();
    const orders: OrderLookup = {
      order: async () => {
        reads++;
        return { paid: true, deliverBy: T0 + 5000, payee: A.hex };
      },
    };
    const h = mk({ env: { PAY_POW_BITS: "8" }, orders });
    const work = async () => {
      const r = await h.call("GET", "/v1/pay/pow");
      expect(r.status).toBe(200);
      return { challenge: r.json.challenge, x: solve(r.json.challenge, r.json.difficulty) };
    };
    const first = sealed();
    expect((await h.post(A, id, first, { pow: await work() })).status).toBe(201);
    for (let i = 1; i < 8; i++) await h.post(A, id, sealed(), { pow: await work() });
    reads = 0;
    const pow = await work();
    for (let i = 0; i < 5; i++)
      expect((await h.post(A, id, sealed(), { pow }, `203.0.113.${i + 1}`)).status).toBe(409);
    expect((await h.post(A, id, first, { pow })).status).toBe(201);
    expect(reads).toBe(0);
  });
});

describe("a request names its relay", () => {
  it("is refused by a relay with another origin, though chain, payee and keys are the same", async () => {
    const one = mk();
    const other = mk({ clock: one.clock, env: { PAY_RELAY_ORIGIN: "https://other.example" } });
    const s = sealed();
    await other.post(A, order(), s);
    const ack = one.ackBody(A, [sha(s)]);
    expect((await one.call("POST", "/v1/pay/inbox/ack", ack)).status).toBe(200);
    expect((await other.call("POST", "/v1/pay/inbox/ack", ack)).status).toBe(403);
  });
});
