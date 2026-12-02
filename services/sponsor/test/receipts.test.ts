import { randomBytes } from "node:crypto";
import { toBech32 } from "@cosmjs/encoding";
import { v2 } from "@liro/envelope";
import { type ClientId, ManualClock } from "@liro/service-kit";
import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { AnchorStore, AnchorSubmitError } from "../src/anchor.js";
import type { ReceiptsAnchorCall } from "../src/anchor-tx.js";
import { parseSponsorConfig } from "../src/config.js";
import { ReceiptService, type ReceiptSettings, ReceiptStore } from "../src/receipts.js";
import { createSponsor } from "../src/sponsor.js";
import { SponsorStore } from "../src/store.js";

const T0 = 1_800_000_000;
const NOW = T0 + 7200;
const ROOM = "ab".repeat(32);
const RELAYER = `0x${"22".repeat(20)}`;
const client: ClientId = { key: "c1", v4: true } as unknown as ClientId;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");

/** A member's device: an account key, one card with the receipts capability, a list that names it, and the receipt key. */
function device(over: { caps?: number } = {}) {
  const account = toBech32("qor", randomBytes(20));
  const accountKp = mldsa87.keygen();
  const receiptKp = mldsa87.keygen();
  const card = v2.signDeviceCard(accountKp.secretKey, {
    account,
    deviceId: randomBytes(16),
    sigAlg: 2,
    mlsSigKey: mldsa87.keygen().publicKey,
    receiptKey: receiptKp.publicKey,
    manifestKey: new Uint8Array(0),
    caps: over.caps ?? v2.CAPS.receipts,
    issuedAt: BigInt(T0),
    expiresAt: BigInt(T0 + 86_400),
    seq: 1n,
    displayName: "phone",
  });
  const cardBytes = v2.encodeDeviceCard(card);
  const cardHash = v2.deviceCardHash(cardBytes);
  const list = v2.signDeviceList(accountKp.secretKey, {
    account,
    seq: 1n,
    issuedAt: BigInt(T0),
    validUntil: BigInt(T0 + 86_400),
    cards: [cardHash],
  });
  return {
    account,
    accountKp,
    receiptKp,
    cardBytes,
    cardHash,
    listBytes: v2.encodeDeviceList(list),
    receipt(i: number, o: Partial<v2.ReceiptBody> = {}, key = receiptKp.secretKey) {
      return v2.encodeReceipt(
        v2.signReceipt(key, {
          roomId: Buffer.from(ROOM, "hex"),
          docId: Buffer.alloc(32, (i % 250) + 1),
          contentId: Buffer.alloc(16, 7),
          kind: 1,
          ts: BigInt(T0 + 3600 + i),
          deviceCardHash: cardHash,
          ...o,
        }),
      );
    },
  };
}
type Dev = ReturnType<typeof device>;
const request = (d: Dev, receipts: Uint8Array[], over: Record<string, unknown> = {}) => ({
  roomId: ROOM,
  receipts: receipts.map((r) => ({ receiptBytes: b64(r) })),
  cards: [b64(d.cardBytes)],
  lists: [b64(d.listBytes)],
  ...over,
});

function rig(
  dev: Dev,
  o: {
    settings?: Partial<ReceiptSettings>;
    flags?: number;
    roles?: number;
    docs?: (doc: string) => boolean;
    tx?: (c: ReceiptsAnchorCall) => Promise<{ txHash: string; block: number; feeUqor?: number }>;
    stopped?: () => boolean;
    store?: ReceiptStore;
    key?: Uint8Array | null;
  } = {},
) {
  const clock = new ManualClock(NOW);
  const store = o.store ?? new ReceiptStore(":memory:");
  const sent: ReceiptsAnchorCall[] = [];
  const spent: (number | undefined)[] = [];
  const svc = new ReceiptService({
    store,
    chain: {
      getRoomFlags: async () => o.flags ?? 8,
      roleOf: async () => o.roles ?? 8,
      getDocument: async (_r, doc) => ({
        status: (o.docs ? o.docs(doc) : true) ? 1 : 0,
        epoch: 0n,
        manifestHash: "00",
      }),
    },
    tx: {
      anchorReceipts: async (c) => {
        sent.push(c);
        return o.tx
          ? o.tx(c)
          : { txHash: `0x${"cd".repeat(32)}`, block: 500 + sent.length, feeUqor: 1000 };
      },
    },
    spend: { stopped: o.stopped ?? (() => false), record: (f) => spent.push(f) },
    clock,
    relayer: RELAYER,
    accountKey: async () => (o.key === undefined ? dev.accountKp.publicKey : o.key),
    settings: o.settings,
  });
  return { svc, store, clock, sent, spent };
}

describe("receipt intake", () => {
  const d = device();

  it("accepts receipts that pass every check and holds them for the batch", async () => {
    const r = rig(d);
    const out = await r.svc.submit(request(d, [d.receipt(1), d.receipt(2), d.receipt(3)]), client);
    expect(out).toEqual({ accepted: 3, duplicate: 0, rejected: [] });
    expect(r.store.pendingCount()).toBe(3);
  });

  it("a repeat is a duplicate, and so is the same event with a different signature", async () => {
    const r = rig(d);
    const a = d.receipt(1);
    await r.svc.submit(request(d, [a]), client);
    const again = await r.svc.submit(request(d, [a, d.receipt(1)]), client); // hedged ML-DSA: another signature
    expect(again).toEqual({ accepted: 0, duplicate: 2, rejected: [] });
    expect(r.store.pendingCount()).toBe(1);
  });

  it("names the reason for each receipt it refuses and keeps the good ones of the same request", async () => {
    const r = rig(d, { docs: (doc) => doc !== "05".repeat(32) });
    const other = device();
    const good = d.receipt(1);
    const out = await r.svc.submit(
      request(
        d,
        [
          good,
          d.receipt(2, { roomId: Buffer.alloc(32, 9) }), // another room
          d.receipt(3, { deviceCardHash: Buffer.alloc(32, 1) }), // a card that is not in the request
          d.receipt(4, {}, mldsa87.keygen().secretKey), // not signed by the card's receipt key
          d.receipt(5, { docId: Buffer.alloc(32, 5) }), // a document the chain does not hold
          d.receipt(6, { ts: BigInt(T0 - 9 * 86_400) }), // far too old
          d.receipt(7, { ts: BigInt(NOW + 3600) }), // in the future
          other.receipt(8), // another device's receipt: its card is not here
        ],
        {},
      ),
      client,
    );
    expect(out.accepted).toBe(1);
    expect(out.rejected).toEqual([
      { index: 1, reason: "wrong_room" },
      { index: 2, reason: "card_missing" },
      { index: 3, reason: "signature_invalid" },
      { index: 4, reason: "document_not_anchored" },
      { index: 5, reason: "too_old" },
      { index: 6, reason: "in_the_future" },
      { index: 7, reason: "card_missing" },
    ]);
  });

  it("refuses a card the account's registered key did not sign, and a missing key or list", async () => {
    const wrongKey = rig(d, { key: mldsa87.keygen().publicKey });
    expect(
      (await wrongKey.svc.submit(request(d, [d.receipt(1)]), client)).rejected[0]?.reason,
    ).toBe("list_required");
    const noKey = rig(d, { key: null });
    expect((await noKey.svc.submit(request(d, [d.receipt(1)]), client)).rejected[0]?.reason).toBe(
      "account_key_missing",
    );
    const noList = rig(d);
    expect(
      (await noList.svc.submit(request(d, [d.receipt(1)], { lists: [] }), client)).rejected[0]
        ?.reason,
    ).toBe("list_required");
    const noCap = device({ caps: v2.CAPS.chat });
    const nc = rig(noCap);
    expect(
      (await nc.svc.submit(request(noCap, [noCap.receipt(1)]), client)).rejected[0]?.reason,
    ).toBe("no_receipts_capability");
  });

  it("refuses a request for a room the sponsor does not serve, or that is paused or has moved", async () => {
    await expect(
      rig(d, { roles: 0 }).svc.submit(request(d, [d.receipt(1)]), client),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(
      rig(d, { flags: (1 << 15) | 8 }).svc.submit(request(d, [d.receipt(1)]), client),
    ).rejects.toMatchObject({ code: "CONFLICT" });
    await expect(
      rig(d, { flags: (1 << 14) | 8 }).svc.submit(request(d, [d.receipt(1)]), client),
    ).rejects.toMatchObject({ code: "CONFLICT" });
  });

  it("refuses a room that does not use receipts", async () => {
    await expect(
      rig(d, { flags: 0 }).svc.submit(request(d, [d.receipt(1)]), client),
    ).rejects.toMatchObject({ code: "CONFLICT" });
  });

  const listWith = (dev: Dev, seq: bigint, cards: Uint8Array[], validUntil = T0 + 86_400) =>
    v2.encodeDeviceList(
      v2.signDeviceList(dev.accountKp.secretKey, {
        account: dev.account,
        seq,
        issuedAt: BigInt(T0),
        validUntil: BigInt(validUntil),
        cards,
      }),
    );

  it("judges a receipt against the newest device list it holds: an older list in a later request does not bring a card back", async () => {
    const dev = device();
    const r = rig(dev);
    const gone = listWith(dev, 2n, [Buffer.alloc(32, 1)]); // seq 2 does not list this card
    const first = await r.svc.submit(
      request(dev, [dev.receipt(1)], { lists: [b64(gone)] }),
      client,
    );
    expect(first.rejected[0]?.reason).toBe("not_listed");
    // the original list (seq 1) names the card, but the sponsor already holds seq 2
    const second = await r.svc.submit(request(dev, [dev.receipt(2)]), client);
    expect(second.rejected[0]?.reason).toBe("not_listed");
    // a newer list that names it again is accepted
    const back = listWith(dev, 3n, [dev.cardHash]);
    const third = await r.svc.submit(
      request(dev, [dev.receipt(3)], { lists: [b64(back)] }),
      client,
    );
    expect(third.accepted).toBe(1);
  });

  it("ignores a list the account's key did not sign (it cannot push out the real one)", async () => {
    const dev = device();
    const r = rig(dev);
    const forged = v2.encodeDeviceList(
      v2.signDeviceList(mldsa87.keygen().secretKey, {
        account: dev.account,
        seq: 9n,
        issuedAt: BigInt(T0),
        validUntil: BigInt(T0 + 86_400),
        cards: [],
      }),
    );
    const out = await r.svc.submit(
      request(dev, [dev.receipt(1)], { lists: [b64(forged)] }),
      client,
    );
    // no valid list was offered or held, so the receipt is judged without one
    expect(out.rejected[0]?.reason).toBe("list_required");
    expect((await r.svc.submit(request(dev, [dev.receipt(2)]), client)).accepted).toBe(1);
  });

  it("refuses a receipt when the only list has run out", async () => {
    const dev = device();
    const r = rig(dev);
    const old = listWith(dev, 5n, [dev.cardHash], T0 + 4000); // ended before NOW
    const out = await r.svc.submit(request(dev, [dev.receipt(1)], { lists: [b64(old)] }), client);
    expect(out.rejected[0]?.reason).toBe("list_expired");
  });

  it("limits the receipts one device may have accepted in a day", async () => {
    const dev = device();
    const r = rig(dev, { settings: { perDevicePerDay: 3 } });
    const out = await r.svc.submit(
      request(
        dev,
        [1, 2, 3, 4, 5].map((i) => dev.receipt(i)),
      ),
      client,
    );
    expect(out.accepted).toBe(3);
    expect(out.rejected.map((x) => x.reason)).toEqual(["device_quota", "device_quota"]);
    const again = await r.svc.submit(request(dev, [dev.receipt(9)]), client);
    expect(again.rejected[0]?.reason).toBe("device_quota");
  });

  it("refuses malformed requests before doing any work", async () => {
    const r = rig(d);
    for (const bad of [
      null,
      [],
      { ...request(d, [d.receipt(1)]), extra: 1 },
      { ...request(d, [d.receipt(1)]), roomId: "AB".repeat(32) },
      { ...request(d, []), receipts: [] },
      { ...request(d, [d.receipt(1)]), cards: "x" },
      { ...request(d, [d.receipt(1)]), lists: undefined },
      { ...request(d, [d.receipt(1)]), cards: ["not base64!"] },
      { ...request(d, [d.receipt(1)]), cards: [b64(randomBytes(40))] },
      { ...request(d, [d.receipt(1)]), receipts: [b64(d.receipt(1))] },
    ])
      await expect(r.svc.submit(bad, client)).rejects.toMatchObject({ code: "BAD_REQUEST" });
    expect(r.store.pendingCount()).toBe(0);
  });

  it("limits the number of receipts per request", async () => {
    const r = rig(d);
    const many = Array.from({ length: v2.MAX_REQUEST_RECEIPTS + 1 }, () => ({
      receiptBytes: "AAAA",
    }));
    await expect(
      r.svc.submit({ roomId: ROOM, receipts: many, cards: [], lists: [] }, client),
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
  });

  it("limits requests per client per hour before any check runs, and receipts per day", async () => {
    const r = rig(d, { settings: { requestsPerHour: 2 } });
    await r.svc.submit(request(d, [d.receipt(1)]), client);
    await r.svc.submit(request(d, [d.receipt(2)]), client);
    await expect(r.svc.submit(request(d, [d.receipt(3)]), client)).rejects.toMatchObject({
      code: "RATE_LIMITED",
    });
    const day = rig(d, { settings: { maxPerDay: 2 } });
    await day.svc.submit(request(d, [d.receipt(1), d.receipt(2)]), client);
    await expect(
      day.svc.submit(request(d, [d.receipt(3)]), { key: "c2" } as unknown as ClientId),
    ).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });
});

describe("hourly anchoring and inclusion proofs", () => {
  const d = device();

  it("waits for the interval, then anchors one root for the room, and every receipt can prove it is in it", async () => {
    const r = rig(d);
    const signed = [1, 2, 3, 4, 5].map((i) => d.receipt(i));
    await r.svc.submit(request(d, signed), client);
    expect(await r.svc.flush()).toEqual({ anchored: 0, failed: 0 });
    expect(r.sent).toHaveLength(0);
    r.clock.advance(3600);
    expect(await r.svc.flush()).toEqual({ anchored: 5, failed: 0 });
    expect(r.sent).toHaveLength(1);
    const call = r.sent[0] as ReceiptsAnchorCall;
    expect(call).toMatchObject({
      roomId: ROOM,
      count: 5,
      fromTs: BigInt(T0 + 3601),
      toTs: BigInt(T0 + 3605),
    });
    expect(r.spent).toEqual([1000]);
    for (const s of signed) {
      const p = r.svc.proof(hex(v2.receiptLeaf(s)));
      expect(p.state).toBe("anchored");
      if (p.state !== "anchored") throw new Error("unreachable");
      const res = v2.verifyInclusion(new Uint8Array(Buffer.from(p.proof, "base64url")), {
        roomId: Buffer.from(call.roomId, "hex"),
        root: Buffer.from(call.root, "hex"),
        count: call.count,
        fromTs: call.fromTs,
        toTs: call.toTs,
      });
      expect(res.ok).toBe(true);
    }
    // a second flush has nothing left
    r.clock.advance(3600);
    expect(await r.svc.flush()).toEqual({ anchored: 0, failed: 0 });
  });

  it("a receipt that is not anchored yet reports pending, and an unknown one is not found", async () => {
    const r = rig(d);
    const s = d.receipt(1);
    await r.svc.submit(request(d, [s]), client);
    expect(r.svc.proof(hex(v2.receiptLeaf(s)))).toEqual({ state: "pending" });
    expect(() => r.svc.proof("00".repeat(32))).toThrow(/no such receipt/);
    expect(() => r.svc.proof("zz")).toThrow(/no such receipt/);
  });

  it("does not send while the day's fee budget is used up, and sends when it is not", async () => {
    let stopped = true;
    const r = rig(d, { stopped: () => stopped });
    await r.svc.submit(request(d, [d.receipt(1)]), client);
    r.clock.advance(3600);
    await r.svc.flush();
    expect(r.sent).toHaveLength(0);
    stopped = false;
    expect((await r.svc.flush()).anchored).toBe(1);
  });

  it("retries a batch that could not be sent, with back-off, and anchors it when the chain answers", async () => {
    let fail = 2;
    const r = rig(d, {
      tx: async () => {
        if (fail-- > 0) throw new AnchorSubmitError("unavailable", "the node is down", 300);
        return { txHash: "0xaa", block: 9, feeUqor: 500 };
      },
    });
    await r.svc.submit(request(d, [d.receipt(1)]), client);
    r.clock.advance(3600);
    await r.svc.flush();
    expect(r.svc.stats()).toMatchObject({ sending: 1, anchored: 0 });
    await r.svc.flush(); // not due yet: the back-off holds
    expect(r.sent).toHaveLength(1);
    r.clock.advance(300);
    await r.svc.flush();
    expect(r.sent).toHaveLength(2);
    r.clock.advance(600);
    await r.svc.flush();
    expect(r.svc.stats()).toMatchObject({ sending: 0, anchored: 1 });
    // the fees a failed send had already spent were booked each time
    expect(r.spent).toEqual([300, 300, 500]);
  });

  it("gives up on a batch the chain keeps reverting, and does not build another from the same receipts", async () => {
    const r = rig(d, {
      tx: async () => {
        throw new AnchorSubmitError("revert", "the room is retired");
      },
    });
    await r.svc.submit(request(d, [d.receipt(1)]), client);
    r.clock.advance(3600);
    for (let i = 0; i < 4; i++) {
      await r.svc.flush();
      r.clock.advance(3600);
    }
    expect(r.sent).toHaveLength(3);
    expect(r.svc.stats()).toMatchObject({ failed: 1, sending: 0, pending: 0 });
  });

  it("after a restart the same unconfirmed batch is sent again, not a second one", async () => {
    const store = new ReceiptStore(":memory:");
    let down = true;
    const first = rig(d, {
      store,
      tx: async () => {
        if (down) throw new AnchorSubmitError("unavailable", "down");
        return { txHash: "0xbb", block: 1 };
      },
    });
    await first.svc.submit(request(d, [d.receipt(1), d.receipt(2)]), client);
    first.clock.advance(3600);
    await first.svc.flush();
    const root = (first.sent[0] as ReceiptsAnchorCall).root;
    down = false;
    const second = rig(d, { store });
    second.clock.set(NOW + 3600 + 4000);
    await second.svc.flush();
    expect(second.sent).toHaveLength(1);
    expect((second.sent[0] as ReceiptsAnchorCall).root).toBe(root);
    expect(second.svc.stats()).toMatchObject({ anchored: 1, sending: 0 });
  });

  it("forgets the receipts of a batch that ended long ago", async () => {
    const r = rig(d, { settings: { retentionDays: 1 } });
    const s = d.receipt(1);
    await r.svc.submit(request(d, [s]), client);
    r.clock.advance(3600);
    await r.svc.flush();
    expect(r.svc.sweep()).toBe(0);
    r.clock.advance(2 * 86_400);
    expect(r.svc.sweep()).toBe(1);
    expect(() => r.svc.proof(hex(v2.receiptLeaf(s)))).toThrow(/no such receipt/);
  });

  it("anchors each room on its own", async () => {
    const r = rig(d);
    await r.svc.submit(request(d, [d.receipt(1)]), client);
    const other = "cd".repeat(32);
    await r.svc.submit(
      request(d, [d.receipt(2, { roomId: Buffer.from(other, "hex") })], { roomId: other }),
      client,
    );
    r.clock.advance(3600);
    await r.svc.flush();
    expect(r.sent.map((c) => c.roomId).sort()).toEqual([ROOM, other].sort());
  });
});

describe("the sponsor's /v1/receipts", () => {
  const d = device();
  const make = () => {
    const clock = new ManualClock(NOW);
    const sent: ReceiptsAnchorCall[] = [];
    const s = createSponsor({
      config: parseSponsorConfig({
        LIRO_PROFILE: "dev",
        ALLOWED_ORIGINS: "https://app.example.eu",
      }),
      chain: { keysOf: async () => ({ pqc: false, kem: false }), allowanceOf: async () => null },
      tx: { grant: async () => ({ txHash: "G" }), revoke: async () => ({ txHash: "R" }) },
      granterAddress: `qor1${"q".repeat(37)}qp`,
      store: new SponsorStore(":memory:"),
      clock,
      anchor: {
        check: { check: async () => Promise.reject(new Error("unused")) },
        tx: { submit: async () => ({ txHash: "T", block: 1 }), isAnchored: async () => false },
        store: new AnchorStore(":memory:"),
        receipts: {
          chain: {
            getRoomFlags: async () => 8,
            roleOf: async () => 8,
            getDocument: async () => ({ status: 1, epoch: 0n, manifestHash: "00" }),
          },
          tx: {
            anchorReceipts: async (c) => {
              sent.push(c);
              return { txHash: `0x${"ee".repeat(32)}`, block: 77 };
            },
          },
          relayer: RELAYER,
          accountKey: async () => d.accountKp.publicKey,
          store: new ReceiptStore(":memory:"),
        },
      },
    });
    return { s, clock, sent };
  };
  const post = (s: ReturnType<typeof make>["s"], body: unknown) =>
    s.app.request("/v1/receipts", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });

  it("answers 202 with the counts, 422 when nothing was accepted, and serves the proof after the anchor", async () => {
    const { s, clock, sent } = make();
    const one = d.receipt(1);
    const ok = await post(s, request(d, [one]));
    expect(ok.status).toBe(202);
    expect(await ok.json()).toEqual({ accepted: 1, duplicate: 0, rejected: [] });
    const none = await post(s, request(d, [d.receipt(2, {}, mldsa87.keygen().secretKey)]));
    expect(none.status).toBe(422);
    const leaf = hex(v2.receiptLeaf(one));
    expect(await (await s.app.request(`/v1/receipts/${leaf}/proof`)).json()).toEqual({
      state: "pending",
    });
    clock.advance(3600);
    await s.receipts?.flush();
    expect(sent).toHaveLength(1);
    const proof = (await (await s.app.request(`/v1/receipts/${leaf}/proof`)).json()) as {
      state: string;
      anchor: { block: number };
    };
    expect(proof.state).toBe("anchored");
    expect(proof.anchor.block).toBe(77);
    expect((await s.app.request(`/v1/receipts/${"0".repeat(64)}/proof`)).status).toBe(404);
  });

  it("is not served when anchoring is off", async () => {
    const off = createSponsor({
      config: parseSponsorConfig({
        LIRO_PROFILE: "dev",
        ALLOWED_ORIGINS: "https://app.example.eu",
      }),
      chain: { keysOf: async () => ({ pqc: false, kem: false }), allowanceOf: async () => null },
      tx: { grant: async () => ({ txHash: "G" }), revoke: async () => ({ txHash: "R" }) },
      granterAddress: `qor1${"q".repeat(37)}qp`,
      store: new SponsorStore(":memory:"),
    });
    expect((await post(off, { roomId: ROOM })).status).toBe(404);
  });
});
