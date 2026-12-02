import { randomBytes } from "node:crypto";
import { toBech32 } from "@cosmjs/encoding";
import { mldsaKeyFingerprint, v2 } from "@liro/envelope";
import { type ClientId, ManualClock } from "@liro/service-kit";
import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it, vi } from "vitest";
import { build } from "../../../packages/envelope/test/support/v2-fixtures.js";
import { AnchorStore, AnchorSubmitError } from "../src/anchor.js";
import type { ReceiptsAnchorCall } from "../src/anchor-tx.js";
import { parseSponsorConfig } from "../src/config.js";
import { ReceiptService, type ReceiptSettings, ReceiptStore } from "../src/receipts.js";
import { restRotationTime } from "../src/rotation-time.js";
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
    rolesFn?: () => number;
    docs?: (doc: string) => boolean;
    tx?: (c: ReceiptsAnchorCall) => Promise<{ txHash: string; block: number; feeUqor?: number }>;
    stopped?: () => boolean;
    store?: ReceiptStore;
    found?: (
      room: string,
      from: bigint,
      want: { root: string; count: number; fromTs: bigint; toTs: bigint },
    ) => Promise<{ txHash: string; block: number } | null>;
    key?: Uint8Array | null;
    /** false: the store knows no contents (they have to come from manifests). */
    seed?: boolean;
    rotationTime?: (cert: { rotationTxHash: Uint8Array }) => Promise<bigint | null>;
    anchoredHash?: (room: string, doc: string, epoch: number) => string | null;
  } = {},
) {
  const clock = new ManualClock(NOW);
  const store = o.store ?? new ReceiptStore(":memory:");
  // the contents the chain's anchored manifests name (the tests' receipts all carry contentId 07…07)
  for (const room of o.seed === false ? [] : [ROOM, "cd".repeat(32)])
    for (let i = 1; i <= 250; i++)
      store.putContent(room, hex(Buffer.alloc(32, i)), "07".repeat(16), 0, NOW);
  const sent: ReceiptsAnchorCall[] = [];
  const spent: (number | undefined)[] = [];
  const svc = new ReceiptService({
    store,
    rotationTime: o.rotationTime,
    lookup: {
      latestBlock: async () => 1000n,
      findReceiptsAnchored: async (room, from, want) =>
        o.found ? o.found(room, from, want) : null,
    },
    chain: {
      getAnchoredHash: async (r, d, e) => (o.anchoredHash ? o.anchoredHash(r, d, e) : null),
      getRoomFlags: async () => o.flags ?? 8,
      roleOf: async () => (o.rolesFn ? o.rolesFn() : (o.roles ?? 8)),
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
    ).toBe("card_signature");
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

  it("keeps a batch the contract refuses while the sponsor is still the relayer, and gives up when it is not", async () => {
    let relayer = 8;
    const r = rig(d, {
      rolesFn: () => relayer,
      tx: async () => {
        throw new AnchorSubmitError("revert", "the room is paused");
      },
    });
    await r.svc.submit(request(d, [d.receipt(1)]), client);
    r.clock.advance(3600);
    for (let i = 0; i < 6; i++) {
      await r.svc.flush();
      r.clock.advance(600);
    }
    // retried every ten minutes, never rebuilt into a second batch
    expect(r.sent).toHaveLength(6);
    expect(r.svc.stats()).toMatchObject({ sending: 1, failed: 0, pending: 0 });
    relayer = 0; // the role is gone: nothing left to wait for
    await r.svc.flush();
    expect(r.svc.stats()).toMatchObject({ sending: 0, failed: 1 });
  });

  it("a receipt whose batch was given up on is taken again when the device sends it again", async () => {
    let relayer = 8;
    const r = rig(d, {
      rolesFn: () => relayer,
      tx: async () => {
        relayer = 0;
        throw new AnchorSubmitError("revert", "NotAuthorized");
      },
    });
    const s = d.receipt(1);
    await r.svc.submit(request(d, [s]), client);
    r.clock.advance(3600);
    await r.svc.flush();
    expect(r.svc.stats().failed).toBe(1);
    relayer = 8; // the role is back
    const again = await r.svc.submit(request(d, [s]), client);
    expect(again).toEqual({ accepted: 1, duplicate: 0, rejected: [] });
    expect(r.svc.stats().pending).toBe(1);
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
          lookup: { latestBlock: async () => 1000n, findReceiptsAnchored: async () => null },
          chain: {
            getAnchoredHash: async () => null,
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
    for (let i = 1; i <= 250; i++)
      s.receiptStore?.putContent(ROOM, hex(Buffer.alloc(32, i)), "07".repeat(16), 0, NOW);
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

// ---- the three limits closed: crash-safe anchoring, the content a receipt names, the key the account had at the time ----

describe("a batch is never anchored twice", () => {
  const d = device();
  const submitAndSend = async (
    store: ReceiptStore,
    tx: NonNullable<NonNullable<Parameters<typeof rig>[1]>["tx"]>,
  ) => {
    const first = rig(d, { store, tx });
    await first.svc.submit(request(d, [d.receipt(1), d.receipt(2)]), client);
    first.clock.advance(3600);
    await first.svc.flush();
    return first;
  };

  it("finds a batch that landed while its answer was lost, and does not send it again", async () => {
    const store = new ReceiptStore(":memory:");
    // the transaction lands, then the answer is lost
    const landed: ReceiptsAnchorCall[] = [];
    await submitAndSend(store, async (c) => {
      landed.push(c);
      throw new AnchorSubmitError("unavailable", "the node dropped the connection");
    });
    const second = rig(d, {
      store,
      found: async (room, _from, want) =>
        room === ROOM && want.root === (landed[0] as ReceiptsAnchorCall).root
          ? { txHash: `0x${"ab".repeat(32)}`, block: 321 }
          : null,
    });
    second.clock.set(NOW + 3600 + 4000);
    await second.svc.flush();
    expect(second.sent).toHaveLength(0);
    expect(second.svc.stats()).toMatchObject({ anchored: 1, sending: 0 });
  });

  it("looks from the block the batch was made at, for exactly its root, count and window", async () => {
    const store = new ReceiptStore(":memory:");
    const sent: ReceiptsAnchorCall[] = [];
    await submitAndSend(store, async (c) => {
      sent.push(c);
      throw new AnchorSubmitError("unavailable", "down");
    });
    const asked: { room: string; from: bigint; want: Record<string, unknown> }[] = [];
    const second = rig(d, {
      store,
      found: async (room, from, want) => {
        asked.push({ room, from, want });
        return null;
      },
    });
    second.clock.set(NOW + 3600 + 4000);
    await second.svc.flush();
    expect(asked).toHaveLength(1);
    expect(asked[0]).toMatchObject({
      room: ROOM,
      from: 950n, // the head (1000) less the margin
      want: { root: (sent[0] as ReceiptsAnchorCall).root, count: 2 },
    });
    expect(second.sent).toHaveLength(1); // not on chain: sent again, the same batch
    expect((second.sent[0] as ReceiptsAnchorCall).root).toBe((sent[0] as ReceiptsAnchorCall).root);
  });

  it("waits while the chain cannot be asked, and while the first transaction may still be mined", async () => {
    const store = new ReceiptStore(":memory:");
    await submitAndSend(store, async () => {
      throw new AnchorSubmitError("unavailable", "down");
    });
    let up = false;
    const second = rig(d, {
      store,
      found: async () => {
        if (!up) throw new Error("rpc down");
        return null;
      },
    });
    second.clock.set(NOW + 3600 + 30); // inside the grace after the first send
    await second.svc.flush();
    expect(second.sent).toHaveLength(0);
    second.clock.advance(120);
    await second.svc.flush(); // the grace is over but the chain cannot say: still no second send
    expect(second.sent).toHaveLength(0);
    up = true;
    second.clock.advance(300);
    await second.svc.flush();
    expect(second.sent).toHaveLength(1);
  });

  it("does not make a batch while the chain's head cannot be read", async () => {
    const store = new ReceiptStore(":memory:");
    const clock = new ManualClock(NOW);
    const svc = new ReceiptService({
      store,
      lookup: {
        latestBlock: async () => {
          throw new Error("down");
        },
        findReceiptsAnchored: async () => null,
      },
      chain: {
        getAnchoredHash: async () => null,
        getRoomFlags: async () => 8,
        roleOf: async () => 8,
        getDocument: async () => ({ status: 1, epoch: 0n, manifestHash: "00" }),
      },
      tx: {
        anchorReceipts: async () => {
          throw new Error("must not send");
        },
      },
      spend: { stopped: () => false, record: () => {} },
      clock,
      relayer: RELAYER,
      accountKey: async () => d.accountKp.publicKey,
    });
    for (let i = 1; i <= 250; i++)
      store.putContent(ROOM, hex(Buffer.alloc(32, i)), "07".repeat(16), 0, NOW);
    await svc.submit(request(d, [d.receipt(1)]), client);
    clock.advance(3600);
    expect(await svc.flush()).toEqual({ anchored: 0, failed: 0 });
    expect(svc.stats()).toMatchObject({ pending: 1, sending: 0 });
  });
});

describe("the content a receipt names", () => {
  const d = device();
  const manifestFor = (contentByte: number, epoch = 0n) => {
    const m = build({ epoch });
    m.roomId = Buffer.from(ROOM, "hex");
    m.body = { ...m.body, contentId: Buffer.alloc(16, contentByte) };
    const bytes = v2.encodeManifest(m);
    const hash = v2.manifestHashOfBytes(bytes);
    const doc = epoch === 0n ? v2.docIdEpoch0(m.roomId, hash) : m.docIdField;
    return { bytes, hash: hex(hash), doc: hex(doc), epoch, m };
  };
  const receiptFor = (doc: string, content: number, i = 1) =>
    d.receipt(i, { docId: Buffer.from(doc, "hex"), contentId: Buffer.alloc(16, content) });

  it("refuses a receipt for a content no anchored manifest names", async () => {
    const r = rig(d, { seed: false });
    const out = await r.svc.submit(request(d, [d.receipt(1)]), client);
    expect(out.rejected[0]?.reason).toBe("content_unknown");
  });

  it("learns a content from a manifest the chain anchored at its epoch, and then accepts receipts for it", async () => {
    const mf = manifestFor(9);
    const r = rig(d, {
      seed: false,
      anchoredHash: (room, doc, epoch) =>
        room === ROOM && doc === mf.doc && epoch === 0 ? mf.hash : null,
    });
    const out = await r.svc.submit(
      request(d, [receiptFor(mf.doc, 9)], { manifests: [b64(mf.bytes)] }),
      client,
    );
    expect(out.accepted).toBe(1);
    // remembered: a later request needs no manifest
    const later = await r.svc.submit(request(d, [receiptFor(mf.doc, 9, 2)]), client);
    expect(later.accepted).toBe(1);
    // another content of the same document is still unknown, and so is the same content under another document
    const other = await r.svc.submit(request(d, [receiptFor(mf.doc, 8, 3)]), client);
    expect(other.rejected[0]?.reason).toBe("content_unknown");
    const otherDoc = await r.svc.submit(request(d, [receiptFor("11".repeat(32), 9, 4)]), client);
    expect(otherDoc.rejected[0]?.reason).toBe("content_unknown");
  });

  it("does not believe a manifest the chain did not anchor (another hash at that epoch, or none)", async () => {
    const mf = manifestFor(9);
    for (const anchored of [(): string | null => "ee".repeat(32), (): string | null => null]) {
      const r = rig(d, { seed: false, anchoredHash: anchored });
      const out = await r.svc.submit(
        request(d, [receiptFor(mf.doc, 9)], { manifests: [b64(mf.bytes)] }),
        client,
      );
      expect(out.rejected[0]?.reason).toBe("content_unknown");
    }
  });

  it("ignores a manifest of another room, refuses one that is not a manifest, and a chain that cannot answer", async () => {
    const mf = manifestFor(9);
    const m2 = build({});
    m2.roomId = Buffer.alloc(32, 5); // another room
    const foreign = v2.encodeManifest(m2);
    const r = rig(d, { seed: false, anchoredHash: () => mf.hash });
    const out = await r.svc.submit(
      request(d, [receiptFor(mf.doc, 9)], { manifests: [b64(foreign)] }),
      client,
    );
    expect(out.rejected[0]?.reason).toBe("content_unknown");
    await expect(
      r.svc.submit(request(d, [d.receipt(1)], { manifests: [b64(randomBytes(50))] }), client),
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    const down = rig(d, {
      seed: false,
      anchoredHash: () => {
        throw new Error("rpc down");
      },
    });
    await expect(
      down.svc.submit(request(d, [receiptFor(mf.doc, 9)], { manifests: [b64(mf.bytes)] }), client),
    ).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });

  it("accepts a receipt for the content of an earlier epoch while a newer one is anchored", async () => {
    const e0 = manifestFor(1);
    const r = rig(d, {
      seed: false,
      anchoredHash: (_r, doc, epoch) => (doc === e0.doc && epoch === 0 ? e0.hash : null),
    });
    const out = await r.svc.submit(
      request(d, [receiptFor(e0.doc, 1)], { manifests: [b64(e0.bytes)] }),
      client,
    );
    expect(out.accepted).toBe(1);
  });
});

describe("the key the account had at the receipt's time", () => {
  /** An account that rotated from `oldKp` to `newKp` at `effective` (Unix seconds), with the certificate that says so. */
  function rotated(effective: number, reason: 1 | 2 = 1) {
    const account = toBech32("qor", randomBytes(20));
    const oldKp = mldsa87.keygen();
    const newKp = mldsa87.keygen();
    const cert = v2.signRotationCert(oldKp.secretKey, newKp.secretKey, {
      account,
      oldKeyFp: Buffer.from(mldsaKeyFingerprint(oldKp.publicKey).slice(2), "hex"),
      oldKey: oldKp.publicKey,
      newKeyFp: Buffer.from(mldsaKeyFingerprint(newKp.publicKey).slice(2), "hex"),
      newKey: newKp.publicKey,
      effectiveTime: BigInt(effective),
      reason,
      rotationSeq: 1n,
      rotationTxHash: randomBytes(32),
      rotationHeight: 100n,
    });
    const receiptKp = mldsa87.keygen();
    const mkCard = (key: Uint8Array, issuedAt: number) =>
      v2.signDeviceCard(key, {
        account,
        deviceId: randomBytes(16),
        sigAlg: 2,
        mlsSigKey: mldsa87.keygen().publicKey,
        receiptKey: receiptKp.publicKey,
        manifestKey: new Uint8Array(0),
        caps: v2.CAPS.receipts,
        issuedAt: BigInt(issuedAt),
        expiresAt: BigInt(issuedAt + 86_400),
        seq: 1n,
        displayName: "phone",
      });
    const mkList = (key: Uint8Array, seq: bigint, cards: Uint8Array[], issuedAt = T0) =>
      v2.encodeDeviceList(
        v2.signDeviceList(key, {
          account,
          seq,
          issuedAt: BigInt(issuedAt),
          validUntil: BigInt(issuedAt + 86_400),
          cards,
        }),
      );
    const receipt = (cardHash: Uint8Array, ts: number, i = 1) =>
      v2.encodeReceipt(
        v2.signReceipt(receiptKp.secretKey, {
          roomId: Buffer.from(ROOM, "hex"),
          docId: Buffer.alloc(32, 1),
          contentId: Buffer.alloc(16, 7),
          kind: 1,
          ts: BigInt(ts + i),
          deviceCardHash: cardHash,
        }),
      );
    return {
      account,
      effective,
      oldKp,
      newKp,
      cert: v2.encodeRotationCert(cert),
      mkCard,
      mkList,
      receipt,
    };
  }
  const reqOf = (
    cardBytes: Uint8Array,
    list: Uint8Array,
    receipts: Uint8Array[],
    extra: object = {},
  ) => ({
    roomId: ROOM,
    receipts: receipts.map((x) => ({ receiptBytes: b64(x) })),
    cards: [b64(cardBytes)],
    lists: [b64(list)],
    ...extra,
  });
  // the chain's registered key is the NEW one; the chain confirms each rotation at the time the certificate claims
  const keyRig = (a: ReturnType<typeof rotated>, when: number | null = a.effective) =>
    rig(device(), {
      key: a.newKp.publicKey,
      rotationTime: async () => (when === null ? null : BigInt(when)),
    });

  it("accepts a receipt dated before the rotation from a card the old key signed, with the certificate", async () => {
    const a = rotated(T0 + 5000);
    const card = v2.encodeDeviceCard(a.mkCard(a.oldKp.secretKey, T0));
    const hash = v2.deviceCardHash(card);
    // a list the NEW key signed names the old card
    const list = a.mkList(a.newKp.secretKey, 2n, [hash]);
    const r = keyRig(a);
    const out = await r.svc.submit(
      reqOf(card, list, [a.receipt(hash, T0 + 3600)], { rotations: [b64(a.cert)] }),
      client,
    );
    expect(out).toEqual({ accepted: 1, duplicate: 0, rejected: [] });
  });

  it("refuses a receipt dated after the rotation from a card the old key signed", async () => {
    const a = rotated(T0 + 5000);
    const card = v2.encodeDeviceCard(a.mkCard(a.oldKp.secretKey, T0));
    const hash = v2.deviceCardHash(card);
    const list = a.mkList(a.newKp.secretKey, 2n, [hash]);
    const r = keyRig(a);
    const out = await r.svc.submit(
      reqOf(card, list, [a.receipt(hash, T0 + 6000)], { rotations: [b64(a.cert)] }),
      client,
    );
    expect(out.rejected[0]?.reason).toBe("key_retired");
  });

  it("refuses a card signed by a key that was reported compromised, even for a time before the report", async () => {
    const a = rotated(T0 + 5000, 2);
    const card = v2.encodeDeviceCard(a.mkCard(a.oldKp.secretKey, T0));
    const hash = v2.deviceCardHash(card);
    const list = a.mkList(a.newKp.secretKey, 2n, [hash]);
    const out = await keyRig(a).svc.submit(
      reqOf(card, list, [a.receipt(hash, T0 + 3600)], { rotations: [b64(a.cert)] }),
      client,
    );
    expect(out.rejected[0]?.reason).toBe("key_compromised");
  });

  it("without the certificate a card of the old key is not believed", async () => {
    const a = rotated(T0 + 5000);
    const card = v2.encodeDeviceCard(a.mkCard(a.oldKp.secretKey, T0));
    const hash = v2.deviceCardHash(card);
    const list = a.mkList(a.newKp.secretKey, 2n, [hash]);
    const out = await keyRig(a).svc.submit(reqOf(card, list, [a.receipt(hash, T0 + 3600)]), client);
    expect(out.rejected[0]?.reason).toBe("card_signature");
  });

  it("does not believe a certificate for another key, or one that does not lead to the registered key", async () => {
    const a = rotated(T0 + 5000);
    const b = rotated(T0 + 5000); // another account's rotation
    const card = v2.encodeDeviceCard(a.mkCard(a.oldKp.secretKey, T0));
    const hash = v2.deviceCardHash(card);
    const list = a.mkList(a.newKp.secretKey, 2n, [hash]);
    const out = await keyRig(a).svc.submit(
      reqOf(card, list, [a.receipt(hash, T0 + 3600)], { rotations: [b64(b.cert)] }),
      client,
    );
    expect(out.rejected[0]?.reason).toBe("card_signature");
  });

  it("accepts a card the NEW key signed, whatever the certificates say", async () => {
    const a = rotated(T0 + 5000);
    const card = v2.encodeDeviceCard(a.mkCard(a.newKp.secretKey, T0 + 5001));
    const hash = v2.deviceCardHash(card);
    const list = a.mkList(a.newKp.secretKey, 2n, [hash], T0 + 5001);
    const out = await keyRig(a).svc.submit(reqOf(card, list, [a.receipt(hash, T0 + 6000)]), client);
    // list/card valid from T0+5001: the receipt at T0+6001 is inside both
    expect(out.accepted).toBe(1);
  });

  it("a list signed by the key the account has rotated away from does not lock out the new key's lists", async () => {
    const a = rotated(T0 + 5000);
    const card = v2.encodeDeviceCard(a.mkCard(a.newKp.secretKey, T0 + 5001));
    const hash = v2.deviceCardHash(card);
    const r = keyRig(a);
    // planted before the rotation, by whoever held the old key, with an enormous number
    const planted = a.mkList(a.oldKp.secretKey, 2n ** 60n, [], T0);
    await r.svc.submit(
      reqOf(card, planted, [a.receipt(hash, T0 + 6000)], { rotations: [b64(a.cert)] }),
      client,
    );
    const real = a.mkList(a.newKp.secretKey, 2n, [hash], T0 + 5001);
    const out = await r.svc.submit(
      reqOf(card, real, [a.receipt(hash, T0 + 6000, 2)], { rotations: [b64(a.cert)] }),
      client,
    );
    expect(out.accepted).toBe(1);
  });
});

describe("what one request costs", () => {
  it("verifies each card and each list once, so a request of junk receipts costs one signature check each", async () => {
    const d = device();
    const r = rig(d);
    const junk = Array.from({ length: 60 }, (_, i) =>
      d.receipt(i + 1, {}, mldsa87.keygen().secretKey),
    );
    const spy = vi.spyOn(mldsa87, "verify");
    const out = await r.svc.submit(request(d, junk), client);
    const calls = spy.mock.calls.length;
    spy.mockRestore();
    expect(out.accepted).toBe(0);
    expect(out.rejected).toHaveLength(60);
    // 60 receipt signatures, plus the list and the card once, and the codec's own pass over the first receipt (card and list again)
    expect(calls).toBeLessThanOrEqual(60 + 6);
  });

  it("limits requests across all clients, not only per client", async () => {
    const d = device();
    const r = rig(d, { settings: { aggregateRequestsPerHour: 3, requestsPerHour: 10 } });
    for (let i = 0; i < 3; i++)
      await r.svc.submit(request(d, [d.receipt(i + 1)]), { key: `c${i}` } as unknown as ClientId);
    await expect(
      r.svc.submit(request(d, [d.receipt(9)]), { key: "c9" } as unknown as ClientId),
    ).rejects.toMatchObject({ code: "RATE_LIMITED" });
  });

  it("limits one room's receipts per day", async () => {
    const d = device();
    const r = rig(d, { settings: { perRoomPerDay: 2, perDevicePerDay: 50 } });
    const out = await r.svc.submit(
      request(
        d,
        [1, 2, 3, 4].map((i) => d.receipt(i)),
      ),
      client,
    );
    expect(out.accepted).toBe(2);
    expect(out.rejected.map((x) => x.reason)).toEqual(["room_quota", "room_quota"]);
  });
});

describe("when a rotation happened, according to the chain", () => {
  // reuses the rotated-account helpers above through a fresh describe-local copy of the rig
  const certOf = (effective: number) => {
    const account = toBech32("qor", randomBytes(20));
    const oldKp = mldsa87.keygen();
    const newKp = mldsa87.keygen();
    const cert = v2.signRotationCert(oldKp.secretKey, newKp.secretKey, {
      account,
      oldKeyFp: Buffer.from(mldsaKeyFingerprint(oldKp.publicKey).slice(2), "hex"),
      oldKey: oldKp.publicKey,
      newKeyFp: Buffer.from(mldsaKeyFingerprint(newKp.publicKey).slice(2), "hex"),
      newKey: newKp.publicKey,
      effectiveTime: BigInt(effective),
      reason: 1,
      rotationSeq: 1n,
      rotationTxHash: randomBytes(32),
      rotationHeight: 100n,
    });
    const receiptKp = mldsa87.keygen();
    const card = v2.signDeviceCard(oldKp.secretKey, {
      account,
      deviceId: randomBytes(16),
      sigAlg: 2,
      mlsSigKey: mldsa87.keygen().publicKey,
      receiptKey: receiptKp.publicKey,
      manifestKey: new Uint8Array(0),
      caps: v2.CAPS.receipts,
      issuedAt: BigInt(T0),
      expiresAt: BigInt(T0 + 86_400),
      seq: 1n,
      displayName: "phone",
    });
    const cardBytes = v2.encodeDeviceCard(card);
    const hash = v2.deviceCardHash(cardBytes);
    const list = v2.encodeDeviceList(
      v2.signDeviceList(newKp.secretKey, {
        account,
        seq: 2n,
        issuedAt: BigInt(T0),
        validUntil: BigInt(T0 + 86_400),
        cards: [hash],
      }),
    );
    const receipt = (ts: number) =>
      v2.encodeReceipt(
        v2.signReceipt(receiptKp.secretKey, {
          roomId: Buffer.from(ROOM, "hex"),
          docId: Buffer.alloc(32, 1),
          contentId: Buffer.alloc(16, 7),
          kind: 1,
          ts: BigInt(ts),
          deviceCardHash: hash,
        }),
      );
    const req = (ts: number) => ({
      roomId: ROOM,
      receipts: [{ receiptBytes: b64(receipt(ts)) }],
      cards: [b64(cardBytes)],
      lists: [b64(list)],
      rotations: [b64(v2.encodeRotationCert(cert))],
    });
    return { newKp, req };
  };
  const run = (
    a: ReturnType<typeof certOf>,
    rotationTime?: (c: { rotationTxHash: Uint8Array }) => Promise<bigint | null>,
  ) => rig(device(), { key: a.newKp.publicKey, rotationTime });

  it("a rotation the chain does not confirm gives the old key no standing, whatever the certificate says", async () => {
    const a = certOf(T0 + 5000);
    expect(
      (await run(a, async () => null).svc.submit(a.req(T0 + 3600), client)).rejected[0]?.reason,
    ).toBe("rotation_unconfirmed");
    // and so does a sponsor with no way to ask the chain
    expect((await run(a).svc.submit(a.req(T0 + 3600), client)).rejected[0]?.reason).toBe(
      "rotation_unconfirmed",
    );
  });

  it("judges at the later of the certificate's date and the chain's: a chain time before the claim changes nothing, a later one extends it", async () => {
    const a = certOf(T0 + 5000);
    // the chain says the rotation was earlier than claimed: the certificate's later date still stands
    expect(
      (await run(a, async () => BigInt(T0 + 100)).svc.submit(a.req(T0 + 3600), client)).accepted,
    ).toBe(1);
    // a receipt dated after both is refused
    expect(
      (await run(a, async () => BigInt(T0 + 100)).svc.submit(a.req(T0 + 5500), client)).rejected[0]
        ?.reason,
    ).toBe("key_retired");
    // the chain says the rotation happened later than claimed: the later time is the one that counts
    expect(
      (await run(a, async () => BigInt(T0 + 6000)).svc.submit(a.req(T0 + 5500), client)).accepted,
    ).toBe(1);
  });

  it("cannot be answered right now: the request is refused with 503, not judged", async () => {
    const a = certOf(T0 + 5000);
    await expect(
      run(a, async () => {
        throw new Error("rest down");
      }).svc.submit(a.req(T0 + 3600), client),
    ).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });
});

describe("the chain's rotation time over REST", () => {
  const ACCOUNT = "qor1rotator";
  const cert = {
    account: ACCOUNT,
    rotationTxHash: Buffer.alloc(32, 0xab),
    rotationHeight: 11112971n,
  };
  const fakeFetch = (status: number, body: unknown): typeof fetch =>
    (async () =>
      new Response(typeof body === "string" ? body : JSON.stringify(body), {
        status,
      })) as typeof fetch;
  /** The shape diana answers for a rotation (read-only check of devtest's rotation, block 11112971): height is a STRING, code a number. */
  const tx = (
    o: {
      code?: number;
      height?: string;
      timestamp?: string;
      messages?: { "@type": string; sender?: string }[];
    } = {},
  ) => ({
    tx: {
      body: {
        messages: o.messages ?? [{ "@type": "/qorechain.pqc.v1.MsgRotatePQCKey", sender: ACCOUNT }],
      },
    },
    tx_response: {
      height: "11112971",
      txhash: "9E9A9C78D4D6C7C6667E23CA737C2BB8A0B0FF771AA8FD4DE469B9569B539249",
      code: 0,
      timestamp: "2026-12-01T22:53:06Z",
      ...(o.code !== undefined ? { code: o.code } : {}),
      ...(o.height !== undefined ? { height: o.height } : {}),
      ...(o.timestamp !== undefined ? { timestamp: o.timestamp } : {}),
    },
  });

  it("returns the block time of a successful rotation of this account at the claimed height", async () => {
    const t = restRotationTime("https://rest.example", fakeFetch(200, tx()));
    expect(await t(cert)).toBe(BigInt(Date.parse("2026-12-01T22:53:06Z") / 1000));
  });

  it("does not confirm a failed transaction, another height, a missing one or a bad time", async () => {
    for (const f of [
      fakeFetch(200, tx({ code: 5 })),
      fakeFetch(200, tx({ height: "11112972" })),
      fakeFetch(404, { code: 5 }),
      fakeFetch(200, tx({ timestamp: "never" })),
      fakeFetch(200, {}),
    ])
      expect(await restRotationTime("https://rest.example", f)(cert)).toBeNull();
  });

  it("does not take a successful transaction that is not a rotation of this account for one", async () => {
    for (const messages of [
      [{ "@type": "/cosmos.bank.v1beta1.MsgSend", sender: ACCOUNT }],
      [{ "@type": "/qorechain.pqc.v1.MsgRotatePQCKey", sender: "qor1someoneelse" }],
      [{ "@type": "/qorechain.pqc.v1.MsgRegisterPQCKeyV2", sender: ACCOUNT }],
      [],
    ])
      expect(
        await restRotationTime("https://rest.example", fakeFetch(200, tx({ messages })))(cert),
      ).toBeNull();
    // the rotation among several messages counts
    expect(
      await restRotationTime(
        "https://rest.example",
        fakeFetch(
          200,
          tx({
            messages: [
              { "@type": "/cosmos.bank.v1beta1.MsgSend", sender: "qor1x" },
              { "@type": "/qorechain.pqc.v1.MsgRotatePQCKey", sender: ACCOUNT },
            ],
          }),
        ),
      )(cert),
    ).not.toBeNull();
  });

  it("cannot be asked when the node errors or answers nonsense", async () => {
    await expect(
      restRotationTime("https://rest.example", fakeFetch(503, ""))(cert),
    ).rejects.toThrow();
    await expect(
      restRotationTime("https://rest.example", fakeFetch(200, "<html>"))(cert),
    ).rejects.toThrow();
    await expect(
      restRotationTime("https://rest.example", fakeFetch(200, "x".repeat(300_000)))(cert),
    ).rejects.toThrow();
  });

  it("asks for the transaction by its upper-case hash and refuses redirects", async () => {
    let seen = "";
    let init: RequestInit | undefined;
    const f = (async (u: string, i?: RequestInit) => {
      seen = u;
      init = i;
      return new Response(JSON.stringify(tx()), { status: 200 });
    }) as unknown as typeof fetch;
    await restRotationTime("https://rest.example/", f)(cert);
    expect(seen).toBe(`https://rest.example/cosmos/tx/v1beta1/txs/${"AB".repeat(32)}`);
    expect(init?.redirect).toBe("error");
  });
});
