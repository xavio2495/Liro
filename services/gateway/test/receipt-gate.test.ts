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
/** A request that is served: the policy passes, then the download is minted and the receipt goes to the forwarder. */
const mint = async (...a: Parameters<typeof ask>) => {
  const r = await ask(...a);
  r?.afterMint?.();
};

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

describe("a room that requires receipts", () => {
  it("serves a member who sends a valid receipt, and queues it for the sponsor", async () => {
    const h = rig({ forward: true });
    const verdict = await ask(h.w, { leaf: h.w.leaf }, "member", BODY, {
      receiptBundle: h.r.bundle(h.w),
    });
    // nothing is sent on before the download is really minted
    expect(h.forwarder?.size).toBe(0);
    verdict?.afterMint?.();
    expect(h.forwarder?.size).toBe(1);
  });

  it("refuses a member without a receipt", async () => {
    const h = rig();
    await expect(ask(h.w, { leaf: h.w.leaf })).rejects.toMatchObject({
      code: "FORBIDDEN",
      message: expect.stringContaining("requires a signed receipt"),
    });
  });

  it("does not ask for a receipt in a room that does not require one, or of a link, or for a file request", async () => {
    const plain = rig({ flags: 0 });
    await expect(ask(plain.w, { leaf: plain.w.leaf })).resolves.toBeUndefined();
    await expect(ask(plain.w, undefined, "request", "q".repeat(26))).resolves.toBeUndefined();
  });

  it("refuses a receipt for another document, content, room, or one that is not a fetch", async () => {
    const h = rig();
    const q = (b: ReceiptBundle) =>
      ask(h.w, { leaf: h.w.leaf }, "member", BODY, { receiptBundle: b });
    for (const [what, bundle] of [
      ["wrong_document", h.r.bundle(h.w, { doc: "7".repeat(64) })],
      ["wrong_content", h.r.bundle(h.w, { content: "8".repeat(32) })],
      ["wrong_room", h.r.bundle(h.w, { room: "9".repeat(64) })],
      ["not a fetch", h.r.bundle(h.w, { kind: 2 })],
    ] as const)
      await expect(q(bundle), what).rejects.toMatchObject({
        code: "FORBIDDEN",
        message: expect.stringContaining(what),
      });
  });

  it("refuses a forged receipt: signed by a key that is not the card's receipt key", async () => {
    const h = rig();
    await expect(
      ask(h.w, { leaf: h.w.leaf }, "member", BODY, {
        receiptBundle: h.r.bundle(h.w, { key: mldsa87.keygen().secretKey }),
      }),
    ).rejects.toMatchObject({ message: expect.stringContaining("signature_invalid") });
  });

  it("refuses a card the account's registered key did not sign, and an account with no key", async () => {
    const other = rig({ key: "other" });
    await expect(
      ask(other.w, { leaf: other.w.leaf }, "member", BODY, {
        receiptBundle: other.r.bundle(other.w),
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    const none = rig({ key: "none" });
    await expect(
      ask(none.w, { leaf: none.w.leaf }, "member", BODY, { receiptBundle: none.r.bundle(none.w) }),
    ).rejects.toMatchObject({ message: expect.stringContaining("account_key_missing") });
  });

  it("refuses a stale receipt, a receipt from the future, and a list that has run out", async () => {
    const h = rig();
    const q = (ts: number) =>
      ask(h.w, { leaf: h.w.leaf }, "member", BODY, { receiptBundle: h.r.bundle(h.w, { ts }) });
    await expect(q(NOW - 8 * 86_400)).rejects.toMatchObject({
      message: expect.stringContaining("too_old"),
    });
    await expect(q(NOW + 3600)).rejects.toMatchObject({
      message: expect.stringContaining("in_the_future"),
    });
    h.clockRef.now = () => NOW + 90_000; // past the card's and the list's end
    await expect(q(NOW - 10)).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("refuses malformed bundles", async () => {
    const h = rig();
    const good = h.r.bundle(h.w);
    for (const bad of [
      { ...good, receipt: "AAAA" },
      { ...good, card: "AAAA" },
      { ...good, list: "AAAA" },
      { ...good, rotations: ["AAAA"] },
    ])
      await expect(
        ask(h.w, { leaf: h.w.leaf }, "member", BODY, { receiptBundle: bad }),
      ).rejects.toMatchObject({ message: expect.stringContaining("malformed") });
  });

  it("answers 503 when the chain's REST cannot be read, and when this gateway cannot check receipts at all", async () => {
    const down = rig({ key: "down" });
    await expect(
      ask(down.w, { leaf: down.w.leaf }, "member", BODY, { receiptBundle: down.r.bundle(down.w) }),
    ).rejects.toMatchObject({ code: "UNAVAILABLE" });
    const blind = world({ flags: REQUIRED }); // no gate configured
    await expect(ask(blind, { leaf: blind.leaf })).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });

  it("does not take a receipt as a replacement for the chain checks: a revoked leaf is refused first", async () => {
    const h = rig();
    h.w.chain.revoke(h.w.roomId, h.w.docId, h.w.leaf);
    await expect(
      ask(h.w, { leaf: h.w.leaf }, "member", BODY, { receiptBundle: h.r.bundle(h.w) }),
    ).rejects.toMatchObject({ message: expect.stringContaining("revoked") });
  });
});

describe("one receipt, one download", () => {
  it("a receipt is used once, and only while it is fresh", async () => {
    const h = rig();
    const b = h.r.bundle(h.w);
    await ask(h.w, { leaf: h.w.leaf }, "member", BODY, { receiptBundle: b });
    await expect(
      ask(h.w, { leaf: h.w.leaf }, "member", BODY, { receiptBundle: b }),
    ).rejects.toMatchObject({ message: expect.stringContaining("already_used") });
    // the same event signed again (hedged signatures differ) is the same body: also used
    const again = h.r.bundle(h.w);
    await expect(
      ask(h.w, { leaf: h.w.leaf }, "member", BODY, { receiptBundle: again }),
    ).rejects.toMatchObject({ message: expect.stringContaining("already_used") });
    await expect(
      ask(h.w, { leaf: h.w.leaf }, "member", BODY, {
        receiptBundle: h.r.bundle(h.w, { ts: NOW - 3000 }),
      }),
    ).rejects.toMatchObject({ message: expect.stringContaining("too_old") });
  });

  it("a receipt refused for another reason is not spent", async () => {
    const h = rig();
    h.w.chain.revoke(h.w.roomId, h.w.docId, h.w.leaf);
    const b = h.r.bundle(h.w);
    await expect(
      ask(h.w, { leaf: h.w.leaf }, "member", BODY, { receiptBundle: b }),
    ).rejects.toMatchObject({ message: expect.stringContaining("revoked") });
    // (the chain check comes first: the receipt was never looked at, so it can still be used elsewhere)
    const other = rig();
    const b2 = other.r.bundle(other.w, { doc: "7".repeat(64) });
    await expect(
      ask(other.w, { leaf: other.w.leaf }, "member", BODY, { receiptBundle: b2 }),
    ).rejects.toMatchObject({ message: expect.stringContaining("wrong_document") });
    await expect(
      ask(other.w, { leaf: other.w.leaf }, "member", BODY, {
        receiptBundle: other.r.bundle(other.w),
      }),
    ).resolves.toBeDefined();
  });

  it("a re-sign inside a live download session needs no new receipt, but still passes the chain checks", async () => {
    const h = rig();
    const live = (bundle?: ReceiptBundle) =>
      h.w.policy.check({
        blob: { blobId: BODY },
        kind: "member",
        proof: { leaf: h.w.leaf },
        token: new Uint8Array(32).fill(5),
        sessionLive: true,
        ...(bundle ? { receiptBundle: bundle } : {}),
      });
    await expect(live()).resolves.toBeUndefined();
    h.w.chain.revoke(h.w.roomId, h.w.docId, h.w.leaf);
    await expect(live()).rejects.toMatchObject({ message: expect.stringContaining("revoked") });
  });
});

describe("what is passed on to the sponsor", () => {
  it("goes out together, one request per room, with cards, lists and the manifest once each", async () => {
    const h = rig({ forward: true });
    for (let i = 0; i < 3; i++)
      await mint(h.w, { leaf: h.w.leaf }, "member", BODY, {
        receiptBundle: h.r.bundle(h.w, { ts: NOW - 10 - i }),
      });
    expect(h.sentTo).toHaveLength(0);
    expect(await h.forwarder?.flush()).toEqual({ sent: 3, kept: 0 });
    expect(h.sentTo).toHaveLength(1);
    const body = h.sentTo[0]?.body as Record<string, unknown[]>;
    expect(body.roomId).toBe(h.w.roomId);
    expect(body.receipts).toHaveLength(3);
    expect(body.cards).toHaveLength(1);
    expect(body.lists).toHaveLength(1);
    expect(body.manifests).toHaveLength(1);
    expect(h.sentTo[0]?.url).toBe("https://sponsor.example/v1/receipts");
  });

  it("keeps what could not be delivered for the next pass, and drops what the sponsor will never take", async () => {
    const h = rig({ forward: true });
    await mint(h.w, { leaf: h.w.leaf }, "member", BODY, { receiptBundle: h.r.bundle(h.w) });
    h.sentStatus.next = 0;
    // first pass: the sponsor is down
    const f = h.forwarder as ReceiptForwarder;
    const real = (f as unknown as { o: { fetchImpl: typeof fetch } }).o;
    const ok = real.fetchImpl;
    real.fetchImpl = (async () => new Response(null, { status: 503 })) as unknown as typeof fetch;
    expect(await f.flush()).toEqual({ sent: 0, kept: 1 });
    real.fetchImpl = (async () => new Response(null, { status: 422 })) as unknown as typeof fetch;
    expect(await f.flush()).toEqual({ sent: 1, kept: 0 }); // refused for good: not kept
    real.fetchImpl = ok;
  });

  it("keeps receipts the sponsor could not take for now (a paused room, a limit, a failure), drops what it refuses for good", async () => {
    for (const [status, kept] of [
      [409, 1],
      [429, 1],
      [503, 1],
      [400, 0],
      [422, 0],
      [403, 0],
    ] as const) {
      const f = new ReceiptForwarder({
        url: "https://sponsor.example/v1/receipts",
        fetchImpl: (async () => new Response(null, { status })) as unknown as typeof fetch,
      });
      f.add({ roomId: "aa".repeat(32), receipt: "r", card: "c", list: "l", rotations: [] }, null);
      expect((await f.flush()).kept, String(status)).toBe(kept);
    }
  });

  it("is built only for an https URL without credentials (plain http for localhost)", () => {
    expect(() => new ReceiptForwarder({ url: "http://sponsor.example/x" })).toThrow(/https/);
    expect(() => new ReceiptForwarder({ url: "https://u:p@sponsor.example/x" })).toThrow(
      /credentials/,
    );
    expect(() => new ReceiptForwarder({ url: "http://127.0.0.1:8789/v1/receipts" })).not.toThrow();
  });
});

describe("the token request carries the bundle", () => {
  const base = { kind: "member", token: "t".repeat(43) };
  const good = { receipt: "AAAA", card: "BBBB", list: "CCCC" };
  it("accepts a bundle, with rotation certificates", () => {
    expect(parseToken({ ...base, receiptBundle: good }).receiptBundle).toEqual(good);
    expect(
      parseToken({ ...base, receiptBundle: { ...good, rotations: ["DDDD"] } }).receiptBundle
        ?.rotations,
    ).toEqual(["DDDD"]);
  });
  it("refuses unknown fields, non-base64url text, empty and oversized parts, too many certificates, and the old `receipt` field", () => {
    for (const bad of [
      { ...good, extra: 1 },
      { ...good, receipt: "not base64!" },
      { ...good, card: "" },
      { ...good, list: "A".repeat(90_001) },
      { ...good, rotations: ["A", "B", "C", "D", "E"] },
      { ...good, rotations: "AAAA" },
    ])
      expect(() => parseToken({ ...base, receiptBundle: bad })).toThrow();
    expect(() => parseToken({ ...base, receipt: "AAAA" })).toThrow();
  });
});

describe("the account's registered key over REST (what the gate reads)", () => {
  it("is the shared reader, null for a missing key", async () => {
    const f = (async () =>
      new Response(JSON.stringify({ found: false }))) as unknown as typeof fetch;
    expect(
      await restAccountKey("https://rest.example", f)("qor1zqmxf2m4tfs7yayjn9le3wlwl4qrz2mq3yqdry"),
    ).toBeNull();
  });
});
void hex;
