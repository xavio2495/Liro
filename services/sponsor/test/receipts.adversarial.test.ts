import { randomBytes } from "node:crypto";
import { toBech32 } from "@cosmjs/encoding";
import { mldsaKeyFingerprint, v2 } from "@liro/envelope";
import { type ClientId, ManualClock } from "@liro/service-kit";
import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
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
    rotationTime?: (cert: { rotationTxHash: Uint8Array }) => Promise<bigint | null>;
    keyOf?: () => Uint8Array | null;
  } = {},
) {
  const clock = new ManualClock(NOW);
  const store = o.store ?? new ReceiptStore(":memory:");
  // the contents the chain's anchored manifests name (the tests' receipts all carry contentId 07…07)
  for (const room of [ROOM, "cd".repeat(32)])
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
      getAnchoredHash: async () => null,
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
    accountKey: async () =>
      o.keyOf ? o.keyOf() : o.key === undefined ? dev.accountKp.publicKey : o.key,
    settings: o.settings,
  });
  return { svc, store, clock, sent, spent };
}

/** Probes of the receipt batcher (dev-tester). */

// a second card of the SAME account (one account key, many devices)
function moreCards(d: Dev, n: number, listSeq = 1n) {
  const cards = Array.from({ length: n }, (_, i) => {
    const receiptKp = mldsa87.keygen();
    const card = v2.signDeviceCard(d.accountKp.secretKey, {
      account: d.account,
      deviceId: randomBytes(16),
      sigAlg: 2,
      mlsSigKey: mldsa87.keygen().publicKey,
      receiptKey: receiptKp.publicKey,
      manifestKey: new Uint8Array(0),
      caps: v2.CAPS.receipts,
      issuedAt: BigInt(T0),
      expiresAt: BigInt(T0 + 86_400),
      seq: BigInt(i + 2),
      displayName: `phone ${i}`,
    });
    const bytes = v2.encodeDeviceCard(card);
    return { receiptKp, bytes, hash: v2.deviceCardHash(bytes) };
  });
  const list = v2.signDeviceList(d.accountKp.secretKey, {
    account: d.account,
    seq: listSeq,
    issuedAt: BigInt(T0),
    validUntil: BigInt(T0 + 86_400),
    cards: cards.map((c) => c.hash).sort(Buffer.compare),
  });
  return { cards, listBytes: v2.encodeDeviceList(list) };
}
const receiptFor = (
  c: { receiptKp: { secretKey: Uint8Array }; hash: Uint8Array },
  i: number,
): Uint8Array =>
  v2.encodeReceipt(
    v2.signReceipt(c.receiptKp.secretKey, {
      roomId: Buffer.from(ROOM, "hex"),
      docId: Buffer.alloc(32, 3),
      contentId: Buffer.alloc(16, 7),
      kind: 1,
      ts: BigInt(T0 + 3600 + i),
      deviceCardHash: c.hash,
    }),
  );

describe("limits per device, per account", () => {
  // SPN-R1: the daily limit is per CARD. One account key can sign as many cards as its list holds (64), so one member can
  // take 64 x the per-device limit a day, and a few accounts fill the whole day's cap (100,000) for every room.
  it("one account cannot multiply its daily allowance by signing more device cards", async () => {
    const d = device();
    const r = rig(d, { settings: { perDevicePerDay: 2 } });
    const m = moreCards(d, 4);
    let accepted = 0;
    for (const c of m.cards) {
      const out = await r.svc.submit(
        {
          roomId: ROOM,
          receipts: [0, 1, 2].map((i) => ({ receiptBytes: b64(receiptFor(c, i)) })),
          cards: m.cards.map((x) => b64(x.bytes)),
          lists: [b64(m.listBytes)],
        },
        { key: `c${accepted}` } as unknown as ClientId,
      );
      accepted += out.accepted;
    }
    // 4 cards x 2 = 8 today; an account-level limit would stop it earlier
    expect(accepted).toBeLessThan(8);
  });

  it("each card is limited on its own (the limit that does exist)", async () => {
    const d = device();
    const r = rig(d, { settings: { perDevicePerDay: 2 } });
    const out = await r.svc.submit(request(d, [d.receipt(1), d.receipt(2), d.receipt(3)]), client);
    expect(out.accepted).toBe(2);
    expect(out.rejected.map((x) => x.reason)).toEqual(["device_quota"]);
  });
});

describe("the key an account signs lists with changes", () => {
  // SPN-R2: the newest list is kept by seq alone. A list signed by a key the account has since rotated away from stays the
  // "newest" for ever when its seq is high: the new key's lists have a lower seq, are never kept, and every receipt of that
  // account is then refused as list_invalid. A stolen key (the very reason to rotate) can plant such a list beforehand.
  it("a list signed by the key the account has rotated away from does not lock out the new key's lists", async () => {
    const d = device();
    const oldKey = d.accountKp;
    let current: Uint8Array = oldKey.publicKey;
    const r = rig(d, { keyOf: () => current });
    // the thief (holding the old key) plants a list with a huge seq while it is still the registered key
    const planted = v2.signDeviceList(oldKey.secretKey, {
      account: d.account,
      seq: 1n << 60n,
      issuedAt: BigInt(T0),
      validUntil: BigInt(T0 + 86_400),
      cards: [d.cardHash],
    });
    await r.svc.submit(
      request(d, [d.receipt(1)], { lists: [b64(v2.encodeDeviceList(planted))] }),
      client,
    );
    // the owner rotates: a new key signs the card and the list (seq continues from what the owner knows: low)
    const newKey = mldsa87.keygen();
    current = newKey.publicKey;
    const receiptKp = mldsa87.keygen();
    const card = v2.signDeviceCard(newKey.secretKey, {
      account: d.account,
      deviceId: randomBytes(16),
      sigAlg: 2,
      mlsSigKey: mldsa87.keygen().publicKey,
      receiptKey: receiptKp.publicKey,
      manifestKey: new Uint8Array(0),
      caps: v2.CAPS.receipts,
      issuedAt: BigInt(T0),
      expiresAt: BigInt(T0 + 86_400),
      seq: 9n,
      displayName: "phone after rotation",
    });
    const cardBytes = v2.encodeDeviceCard(card);
    const hash = v2.deviceCardHash(cardBytes);
    const list = v2.signDeviceList(newKey.secretKey, {
      account: d.account,
      seq: 7n,
      issuedAt: BigInt(T0),
      validUntil: BigInt(T0 + 86_400),
      cards: [hash],
    });
    const out = await r.svc.submit(
      {
        roomId: ROOM,
        receipts: [{ receiptBytes: b64(receiptFor({ receiptKp, hash }, 5)) }],
        cards: [b64(cardBytes)],
        lists: [b64(v2.encodeDeviceList(list))],
      },
      client,
    );
    expect(out.accepted).toBe(1);
  });

  it("a card signed by the old key is refused after the rotation (the stated limit)", async () => {
    const d = device();
    let current: Uint8Array = d.accountKp.publicKey;
    const r = rig(d, { keyOf: () => current });
    current = mldsa87.keygen().publicKey;
    const out = await r.svc.submit(request(d, [d.receipt(1)]), client);
    expect(out.accepted).toBe(0);
  });
});

describe("the device list the batcher believes", () => {
  // documented limit, pinned: the sponsor only learns lists from what devices bring. A removed device that still holds the
  // last list that named it is accepted until a newer list (one that leaves it out) reaches THIS sponsor.
  it("a removed device with the last list that named it is accepted if no newer list has reached the sponsor", async () => {
    const d = device();
    const r = rig(d);
    const out = await r.svc.submit(request(d, [d.receipt(1)]), client);
    expect(out.accepted).toBe(1);
  });

  it("an older or equal list cannot bring a card back once a newer list has left it out", async () => {
    const d = device();
    const r = rig(d);
    const other = v2.deviceCardHash(new Uint8Array(32).fill(5));
    const newer = v2.signDeviceList(d.accountKp.secretKey, {
      account: d.account,
      seq: 2n,
      issuedAt: BigInt(T0),
      validUntil: BigInt(T0 + 86_400),
      cards: [other],
    });
    await r.svc.submit(
      request(d, [d.receipt(1)], { lists: [b64(v2.encodeDeviceList(newer))] }),
      client,
    );
    const out = await r.svc.submit(request(d, [d.receipt(2)]), client); // the old list seq 1 again
    expect(out.accepted).toBe(0);
    expect(out.rejected[0]?.reason).toBe("not_listed");
  });

  it("a list for another account, or signed by another key, is never kept", async () => {
    const d = device();
    const r = rig(d);
    const stranger = mldsa87.keygen();
    const forged = v2.signDeviceList(stranger.secretKey, {
      account: d.account,
      seq: 99n,
      issuedAt: BigInt(T0),
      validUntil: BigInt(T0 + 86_400),
      cards: [],
    });
    await r.svc.submit(
      request(d, [d.receipt(1)], { lists: [b64(v2.encodeDeviceList(forged))] }),
      client,
    );
    const out = await r.svc.submit(request(d, [d.receipt(2)]), client);
    expect(out.accepted).toBe(1); // the real list (seq 1) still decides
  });
});

describe("a batch that cannot be sent", () => {
  const settle = async (r: ReturnType<typeof rig>, rounds: number, stepSeconds: number) => {
    for (let i = 0; i < rounds; i++) {
      r.clock.advance(stepSeconds);
      await r.svc.flush();
    }
  };

  // SPN-R3: a revert is read as "the batch is bad" and given up on after 3 tries (about 15 minutes). A room that is paused
  // for an hour (a revert for the batcher's RELAYER call) loses the hour's receipts: they were accepted ("202"), the batch is
  // failed, the same receipts are now "duplicates" and can never be batched again.
  it("a room paused for an hour does not cost the receipts that were waiting", async () => {
    const d = device();
    let paused = true;
    const r = rig(d, {
      tx: async () => {
        if (paused) throw new AnchorSubmitError("revert", "RoomPaused");
        return { txHash: `0x${"cd".repeat(32)}`, block: 900, feeUqor: 1000 };
      },
    });
    await r.svc.submit(request(d, [d.receipt(1), d.receipt(2)]), client);
    await settle(r, 2, 3601); // the hour passes; the first sends revert
    await settle(r, 6, 600); // the room stays paused for 1 hour in all
    paused = false;
    await settle(r, 3, 600);
    expect(r.svc.stats().anchored).toBeGreaterThan(0);
  });

  it("a failed batch is reported as failed, and its receipts are not silently anchored", async () => {
    const d = device();
    let relayer = 8;
    const r = rig(d, {
      rolesFn: () => relayer, // the sponsor holds the role when the receipts arrive, and loses it afterwards
      tx: async () => {
        relayer = 0;
        throw new AnchorSubmitError("revert", "NotAuthorized");
      },
    });
    const out = await r.svc.submit(request(d, [d.receipt(1)]), client);
    expect(out.accepted).toBe(1);
    await settle(r, 8, 3601);
    expect(r.svc.stats().failed).toBeGreaterThan(0);
    expect(r.svc.stats().anchored).toBe(0);
  });

  it("an unavailable chain is retried, not given up on, within the batch's age limit", async () => {
    const d = device();
    let up = false;
    const r = rig(d, {
      tx: async () => {
        if (!up) throw new AnchorSubmitError("unavailable", "rpc down");
        return { txHash: `0x${"ee".repeat(32)}`, block: 7, feeUqor: 1 };
      },
    });
    await r.svc.submit(request(d, [d.receipt(1)]), client);
    await settle(r, 12, 3601); // half a day of failures
    expect(r.svc.stats().failed).toBe(0);
    up = true;
    await settle(r, 2, 3601);
    expect(r.svc.stats().anchored).toBe(1);
  });
});

describe("a card signed by a key the account has replaced, several receipts in one request", () => {
  // SPN-R5: the key that signed a card is judged once per card per request, at the FIRST receipt's time, and the answer is
  // reused for the card's other receipts. A card the old key signed is good for a receipt dated before the rotation; the same
  // request's receipt dated after it must be refused, and is not.
  const E = T0 + 5000; // the owner-dated time of the rotation
  function rotated() {
    const account = toBech32("qor", randomBytes(20));
    const oldKp = mldsa87.keygen();
    const newKp = mldsa87.keygen();
    const cert = v2.encodeRotationCert(
      v2.signRotationCert(oldKp.secretKey, newKp.secretKey, {
        account,
        oldKeyFp: Buffer.from(mldsaKeyFingerprint(oldKp.publicKey).slice(2), "hex"),
        oldKey: oldKp.publicKey,
        newKeyFp: Buffer.from(mldsaKeyFingerprint(newKp.publicKey).slice(2), "hex"),
        newKey: newKp.publicKey,
        effectiveTime: BigInt(E),
        reason: 1,
        rotationSeq: 1n,
        rotationTxHash: randomBytes(32),
        rotationHeight: 100n,
      }),
    );
    const receiptKp = mldsa87.keygen();
    const card = v2.encodeDeviceCard(
      v2.signDeviceCard(oldKp.secretKey, {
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
      }),
    );
    const hash = v2.deviceCardHash(card);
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
    return { newKp, cert, card, list, receipt };
  }
  const req = (a: ReturnType<typeof rotated>, receipts: Uint8Array[]) => ({
    roomId: ROOM,
    receipts: receipts.map((x) => ({ receiptBytes: b64(x) })),
    cards: [b64(a.card)],
    lists: [b64(a.list)],
    rotations: [b64(a.cert)],
  });

  it("each receipt on its own is judged at its own time (the rule that exists)", async () => {
    const a = rotated();
    const before = await rig(device(), {
      key: a.newKp.publicKey,
      rotationTime: async () => BigInt(E),
    }).svc.submit(req(a, [a.receipt(T0 + 3600)]), client);
    expect(before.accepted).toBe(1);
    const after = await rig(device(), {
      key: a.newKp.publicKey,
      rotationTime: async () => BigInt(E),
    }).svc.submit(req(a, [a.receipt(T0 + 6000)]), client);
    expect(after.rejected[0]?.reason).toBe("key_retired");
  });

  it("a receipt dated after the rotation is refused even when an earlier one of the same card in the request passed", async () => {
    const a = rotated();
    const out = await rig(device(), {
      key: a.newKp.publicKey,
      rotationTime: async () => BigInt(E),
    }).svc.submit(req(a, [a.receipt(T0 + 3600), a.receipt(T0 + 6000)]), client);
    expect(out.accepted).toBe(1);
    expect(out.rejected.map((x) => x.reason)).toEqual(["key_retired"]);
  });
});

describe("the chain's confirmation of a rotation", () => {
  const ACCOUNT = toBech32("qor", randomBytes(20));
  const cert = { account: ACCOUNT, rotationTxHash: randomBytes(32), rotationHeight: 4242n };
  const answer = (type: string, sender = ACCOUNT, over: object = {}) =>
    (async () =>
      new Response(
        JSON.stringify({
          tx: { body: { messages: [{ "@type": type, sender }] } },
          tx_response: { height: "4242", code: 0, timestamp: "2026-12-01T10:00:00Z", ...over },
        }),
        { status: 200 },
      )) as unknown as typeof fetch;

  it("takes the one message type that rotates a key, for this account", async () => {
    expect(
      await restRotationTime(
        "https://r.example",
        answer("/qorechain.pqc.v1.MsgRotatePQCKey"),
      )(cert),
    ).toBe(1_796_119_200n);
  });

  it.fails("does not take a message type that only ends the same way", async () => {
    // any module could name a message "...MsgRotatePQCKey"; the exact type URL is the one the PQC module defines
    expect(
      await restRotationTime("https://r.example", answer("/evil.v1.NotMsgRotatePQCKey"))(cert),
    ).toBeNull();
  });

  it("does not take a rotation message wrapped in an authz exec, a different sender, or a failed code", async () => {
    expect(
      await restRotationTime("https://r.example", answer("/cosmos.authz.v1beta1.MsgExec"))(cert),
    ).toBeNull();
    expect(
      await restRotationTime(
        "https://r.example",
        answer("/qorechain.pqc.v1.MsgRotatePQCKey", toBech32("qor", randomBytes(20))),
      )(cert),
    ).toBeNull();
    expect(
      await restRotationTime(
        "https://r.example",
        answer("/qorechain.pqc.v1.MsgRotatePQCKey", ACCOUNT, { code: 11 }),
      )(cert),
    ).toBeNull();
  });
});
