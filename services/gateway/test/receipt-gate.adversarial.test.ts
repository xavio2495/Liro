import { randomBytes } from "node:crypto";
import { v2 } from "@liro/envelope";
import { restAccountKey } from "@liro/receipt-check";
import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import type { ReceiptBundle } from "../src/api.js";
import { ReceiptForwarder } from "../src/receipt-forwarder.js";
import { ReceiptGate } from "../src/receipt-gate.js";
import { parseToken } from "../src/validate.js";
import { ask, BODY, hex, NOW, type World, world } from "./support/chain-world.js";

const REQUIRED = 8; // the room flag RECEIPTS_REQUIRED
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");

/** A reader's device: an account key, a card with the receipts capability, a list that names it, and a way to sign receipts. */
function reader() {
  const account = `qor1${randomBytes(20).toString("hex")}`;
  const accountKp = mldsa87.keygen();
  const receiptKp = mldsa87.keygen();
  const card = v2.signDeviceCard(accountKp.secretKey, {
    account,
    deviceId: randomBytes(16),
    sigAlg: 2,
    mlsSigKey: mldsa87.keygen().publicKey,
    receiptKey: receiptKp.publicKey,
    manifestKey: new Uint8Array(0),
    caps: v2.CAPS.receipts,
    issuedAt: BigInt(NOW - 3600),
    expiresAt: BigInt(NOW + 80_000),
    seq: 1n,
    displayName: "phone",
  });
  const cardBytes = v2.encodeDeviceCard(card);
  const cardHash = v2.deviceCardHash(cardBytes);
  const list = v2.signDeviceList(accountKp.secretKey, {
    account,
    seq: 1n,
    issuedAt: BigInt(NOW - 3600),
    validUntil: BigInt(NOW + 80_000),
    cards: [cardHash],
  });
  const bundle = (
    w: World,
    o: {
      kind?: 1 | 2;
      room?: string;
      doc?: string;
      content?: string;
      ts?: number;
      key?: Uint8Array;
    } = {},
  ): ReceiptBundle => ({
    receipt: b64(
      v2.encodeReceipt(
        v2.signReceipt(o.key ?? receiptKp.secretKey, {
          roomId: Buffer.from(o.room ?? w.roomId, "hex"),
          docId: Buffer.from(o.doc ?? w.docId, "hex"),
          contentId: Buffer.from(o.content ?? w.contentId, "hex"),
          kind: o.kind ?? 1,
          ts: BigInt(o.ts ?? NOW - 10),
          deviceCardHash: cardHash,
        }),
      ),
    ),
    card: b64(cardBytes),
    list: b64(v2.encodeDeviceList(list)),
  });
  return { account, accountKp, receiptKp, cardBytes, cardHash, list, bundle };
}

function rig(
  o: { key?: "ok" | "other" | "down" | "none"; forward?: boolean; flags?: number } = {},
) {
  const r = reader();
  const sentTo: { url: string; body: Record<string, unknown>; status: number }[] = [];
  const forwarder = o.forward
    ? new ReceiptForwarder({
        url: "https://sponsor.example/v1/receipts",
        fetchImpl: (async (url: string, init: RequestInit) => {
          const status = sentTo.length > 0 && sentStatus.next ? sentStatus.next : 202;
          sentTo.push({ url, body: JSON.parse(String(init.body)), status });
          return new Response(null, { status });
        }) as unknown as typeof fetch,
      })
    : undefined;
  const sentStatus = { next: 0 };
  const clockRef: { now: () => number } = { now: () => NOW };
  const gate = new ReceiptGate({
    accountKey: async () => {
      if (o.key === "down") throw new Error("rest down");
      if (o.key === "none") return null;
      return o.key === "other" ? mldsa87.keygen().publicKey : r.accountKp.publicKey;
    },
    clock: { now: () => clockRef.now() },
  });
  const w = world({ flags: o.flags ?? REQUIRED, receipts: gate, forwarder });
  return { r, w, forwarder, sentTo, sentStatus, clockRef };
}

/** Probes of the receipt gate and the forwarder (dev-tester). */
const serve = (h: ReturnType<typeof rig>, b: ReceiptBundle) =>
  ask(h.w, { leaf: h.w.leaf }, "member", BODY, { receiptBundle: b });

describe("what one receipt buys", () => {
  it("a receipt for another version's content, or signed by another person's card, buys nothing", async () => {
    const h = rig();
    const other = reader(); // another person's device and account
    await expect(serve(h, h.r.bundle(h.w, { content: "00".repeat(16) }))).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    // their card and list, my receipt: the card hash in the receipt is not theirs
    const mine = h.r.bundle(h.w);
    const theirs = other.bundle(h.w);
    await expect(
      serve(h, { receipt: mine.receipt, card: theirs.card, list: theirs.list }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    // their whole bundle: valid for them, but the chain's registered key is mine
    await expect(serve(h, theirs)).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  // GRC-1: the gate asks that the receipt is valid, not that it is NEW. One receipt, signed once, buys as many downloads as
  // its holder likes for as long as it passes the age rule of the sponsor's batcher (7 days), so "every fetch through the
  // gateway is signed by the reader" is false: the signature can be reused, and the audit under-counts.
  it("one receipt buys one download", async () => {
    const h = rig({ forward: true });
    const b = h.r.bundle(h.w);
    await serve(h, b);
    await expect(serve(h, b)).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("a receipt that is fifty minutes old does not buy a download", async () => {
    const h = rig();
    await expect(serve(h, h.r.bundle(h.w, { ts: NOW - 3000 }))).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
  });

  // GRC-3: the receipt is looked up in the used set at the start of verify and entered at the end, with the account key read
  // (a REST call) in between. Two requests with the same receipt, sent together, both pass the lookup before either enters.
  it.fails("the same receipt sent twice at once buys one download", async () => {
    const h = rig();
    const b = h.r.bundle(h.w);
    const results = await Promise.allSettled([serve(h, b), serve(h, b), serve(h, b)]);
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
  });

  it("a receipt dated beyond the allowed clock difference ahead is refused", async () => {
    const h = rig();
    await expect(serve(h, h.r.bundle(h.w, { ts: NOW + 301 }))).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
  });
});

describe("the forwarder", () => {
  const item = (room: string, i: number) => ({
    roomId: room,
    receipt: `r${i}`,
    card: `c${i}`,
    list: `l${i}`,
    rotations: [] as string[],
  });
  const forwarder = (statuses: number[]) => {
    const calls: Record<string, unknown>[] = [];
    let n = 0;
    return {
      calls,
      f: new ReceiptForwarder({
        url: "https://sponsor.example/v1/receipts",
        fetchImpl: (async (_u: string, init: RequestInit) => {
          calls.push(JSON.parse(String(init.body)));
          return new Response(null, { status: statuses[Math.min(n++, statuses.length - 1)] });
        }) as unknown as typeof fetch,
      }),
    };
  };

  it("keeps the newest 2,000 when the sponsor is away, and sends them when it is back", async () => {
    const x = forwarder([503, 202]);
    for (let i = 0; i < 2500; i++) x.f.add(item("aa".repeat(32), i), null);
    expect(x.f.size).toBe(2000);
    expect((await x.f.flush()).kept).toBeGreaterThan(0);
    const back = await x.f.flush();
    expect(back.sent).toBeGreaterThan(0);
    expect(x.f.size).toBe(0);
  });

  it("sends one request per room, at most 256 receipts each", async () => {
    const x = forwarder([202]);
    for (let i = 0; i < 300; i++) x.f.add(item("aa".repeat(32), i), null);
    for (let i = 0; i < 3; i++) x.f.add(item("bb".repeat(32), i), null);
    await x.f.flush();
    expect(x.calls.map((c) => (c.receipts as unknown[]).length).sort((a, b) => a - b)).toEqual([
      3, 44, 256,
    ]);
  });

  it("keeps what a rate limit or a server error refused, and drops what the sponsor refused for good", async () => {
    for (const [status, kept] of [
      [429, true],
      [500, true],
      [502, true],
      [400, false],
      [422, false],
      [403, false],
    ] as const) {
      const x = forwarder([status]);
      x.f.add(item("aa".repeat(32), 1), null);
      await x.f.flush();
      expect(x.f.size > 0, String(status)).toBe(kept);
    }
  });

  // GRC-2: 409 is what the sponsor answers when the room is PAUSED or has MOVED, or does not take receipts for now. A pause
  // is the time a room most needs its audit, and it ends: the forwarder drops what it holds (verified receipts of real
  // downloads) for good, and the audit has a hole for exactly that time.
  it("receipts the sponsor could not take because the room is paused are kept for later", async () => {
    const x = forwarder([409]);
    x.f.add(item("aa".repeat(32), 1), null);
    await x.f.flush();
    expect(x.f.size).toBe(1);
  });

  it("a forward address that is http (not loopback) or carries credentials is refused", () => {
    for (const url of ["http://sponsor.example/v1/receipts", "https://u:p@sponsor.example/x"])
      expect(() => new ReceiptForwarder({ url })).toThrow();
  });
});
