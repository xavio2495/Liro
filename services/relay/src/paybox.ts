// The paid-access request mailbox (SPEC-SERVICES §3.5). A payer's client leaves ONE sealed access request for the account it
// paid; that account's daemon collects it. The relay stores opaque bytes: it cannot read a request, cannot forge one (the
// daemon checks it against the commitment on chain) and holds no key. It can only keep, hand over, delete, or fail to.
//   post    anyone, with proof of work and per-client limits: {payee, orderId, sealed}
//   fetch   only the payee: an ML-DSA signature by the account's key as registered on chain
//   ack     only the payee: deletes the items it names (by the hash of their bytes), one at a time
import { createHash, createHmac } from "node:crypto";
import { toBech32 } from "@cosmjs/encoding";
import { v2 } from "@liro/envelope";
import { ApiError, type ClientId, type Clock, Pow, Windows } from "@liro/service-kit";
import type { AccountKeys } from "./directory.js";
import type { RelayStore } from "./store.js";

export const PAY_MIN_ITEM_BYTES = 1024;
export const PAY_MAX_ITEM_BYTES = 32 * 1024;
export const PAY_ITEMS_PER_ORDER = 8;
export const PAY_ITEMS_PER_BOX = 500;
export const PAY_BYTES_PER_BOX = 8 * 1024 * 1024;
export const PAY_MAX_ANSWER_BYTES = 1024 * 1024;
const NONCE_MEMORY_SECONDS = 600;
/** The name spent proof-of-work challenges are kept under, beside the used nonces (no box is named like this). */
const SPENT_WORK = "pow";

/** What one read of the escrow says about an order. */
export interface PayOrder {
  paid: boolean;
  /** Unix seconds. */
  deliverBy: number;
  /** `0x` and 40 lowercase hex: the payee of the order's offer. */
  payee: string;
}
/** The optional check against the chain: with it, only open, paid orders of the named payee can be filed under. */
export interface OrderLookup {
  /** null: there is no such order. Throws when the chain cannot be read. */
  order(orderId: string): Promise<PayOrder | null>;
}

export interface PayBoxConfig {
  /** This relay's public origin; a fetch or ack signed for another relay is refused. */
  relayOrigin: string;
  /** The EVM chain id a fetch or ack is signed for. */
  chainId: number;
  powBits: number;
  ttlSeconds: number;
  postsPerHour: number;
  fetchAttemptsPerHour: number;
  boxFetchesPerHour: number;
  maxTotalBytes: number;
  aggregateMultiplier: number;
}

export interface PayBoxOptions {
  store: RelayStore;
  keys: AccountKeys;
  clock: Clock;
  config: PayBoxConfig;
  /** Absent: orders are not checked on chain and the size limits are the only control on junk. */
  orders?: OrderLookup;
  /** Keys the proof-of-work challenges (stable across restarts). */
  secret: string;
}

export interface PayItem {
  orderId: string;
  sealed: string;
  itemId: string;
  at: number;
}

export interface PayPost {
  payee: string;
  orderId: string;
  sealed: Uint8Array;
  pow?: { challenge: string; x: string };
}
export interface PaySigned {
  payee: string;
  ts: number;
  nonce: Uint8Array;
  sig: Uint8Array;
}

const sha256 = (b: Uint8Array): Buffer => createHash("sha256").update(b).digest();
const refused = () => new ApiError("FORBIDDEN", "the signed request is not accepted");

export class PayBox {
  private readonly windows = new Windows();
  private readonly pow: Pow;
  private readonly boxKey: Buffer;

  constructor(private readonly o: PayBoxOptions) {
    this.pow = new Pow(createHmac("sha256", o.secret).update("liro-relay/pay-pow").digest());
    this.boxKey = createHmac("sha256", o.secret).update("liro-relay/pay-box").digest();
  }

  describe() {
    const c = this.o.config;
    return {
      chainId: c.chainId,
      // for a person to compare; a client signs the origin it dials, never this
      relay: c.relayOrigin,
      maxItemBytes: PAY_MAX_ITEM_BYTES,
      ttlSeconds: c.ttlSeconds,
      powBits: c.powBits,
      checksChain: this.o.orders !== undefined,
    };
  }

  issuePow() {
    if (this.o.config.powBits === 0) throw new ApiError("NOT_FOUND", "no proof of work is asked");
    return this.pow.issue(this.o.config.powBits, this.o.clock.now());
  }

  /**
   * The key a payee's items are filed under. Keyed with the relay's secret: payee addresses are public, so a plain hash of
   * one could be recomputed by anyone holding a copy of the database. (The order ids kept beside the items are public too,
   * and name an offer and so a payee on chain: a copy of the database is not anonymous.)
   */
  private box(payee: string): string {
    const chain = Buffer.alloc(8);
    chain.writeBigUInt64BE(BigInt(this.o.config.chainId));
    return createHmac("sha256", this.boxKey)
      .update(Buffer.concat([chain, Buffer.from(payee.slice(2), "hex")]))
      .digest("hex");
  }

  private limit(key: string, max: number): void {
    const now = this.o.clock.now();
    const wait = this.windows.wait(key, 1, 3600, max, now);
    if (wait > 0) throw new ApiError("RATE_LIMITED", "too many requests, slow down", wait);
    this.windows.add(key, 1, 3600, now);
  }

  private clientLimit(what: string, client: ClientId, max: number): void {
    this.limit(`${what}:${client.key}`, max);
    this.limit(`${what}a:${client.aggregate}`, max * this.o.config.aggregateMultiplier);
  }

  /**
   * The proof of work is spent BEFORE anything costs the relay (one solved challenge buys one chain read) and is kept on
   * disk, so a restart does not forget it. It is given back when the refusal is not about what was posted: the order or the
   * mailbox is full, the store is full, or the chain cannot be read.
   */
  async post(req: PayPost, client: ClientId): Promise<{ expiresAt: number }> {
    const c = this.o.config;
    this.clientLimit("pp", client, c.postsPerHour);
    let challenge: string | null = null;
    if (c.powBits > 0) {
      const now = this.o.clock.now();
      const spent = this.pow.check(req.pow, c.powBits, now);
      if (!this.o.store.payClaimNonce(SPENT_WORK, spent.challenge, now, spent.expiresAt))
        throw new ApiError("POW_REQUIRED", "proof of work was already used");
      challenge = spent.challenge;
    }
    try {
      return await this.file(req);
    } catch (e) {
      if (challenge !== null && !(e instanceof ApiError && e.code === "FORBIDDEN"))
        this.o.store.payReleaseNonce(SPENT_WORK, challenge);
      throw e;
    }
  }

  /**
   * What the mailbox itself says about a post: the expiry of the same bytes already held, a refusal for a full order, box
   * or store, or undefined when there is room.
   */
  private standing(box: string, req: PayPost, itemId: string): number | undefined {
    this.o.store.payPurge(this.o.clock.now());
    const held = this.o.store.payGet(box, req.orderId, itemId);
    if (held !== undefined) return held;
    if (this.o.store.payOrderCount(box, req.orderId) >= PAY_ITEMS_PER_ORDER)
      throw new ApiError(
        "CONFLICT",
        `ORDER_FULL: this order already holds ${PAY_ITEMS_PER_ORDER} requests`,
      );
    const inBox = this.o.store.payBoxSize(box);
    if (inBox.items >= PAY_ITEMS_PER_BOX || inBox.bytes + req.sealed.length > PAY_BYTES_PER_BOX)
      throw new ApiError("QUOTA_EXCEEDED", "this payee's mailbox is full", 3600);
    if (this.o.store.payTotalBytes() + req.sealed.length > this.o.config.maxTotalBytes)
      throw new ApiError("UNAVAILABLE", "the mailbox store is full", 3600);
    return undefined;
  }

  private async file(req: PayPost): Promise<{ expiresAt: number }> {
    const box = this.box(req.payee);
    const itemId = sha256(req.sealed).toString("hex");
    // asked BEFORE the chain: a post that cannot be filed (or already is) costs no read
    const already = this.standing(box, req, itemId);
    if (already !== undefined) return { expiresAt: already };
    let orderEnds: number | undefined;
    if (this.o.orders) {
      let order: PayOrder | null;
      try {
        order = await this.o.orders.order(req.orderId);
      } catch {
        // never "accept unchecked": the check is the main control on junk
        throw new ApiError("UNAVAILABLE", "the chain cannot be read right now", 30);
      }
      const now = this.o.clock.now();
      if (!order?.paid || order.payee !== req.payee || order.deliverBy <= now)
        throw new ApiError("FORBIDDEN", "there is no open paid order of this payee with that id");
      orderEnds = order.deliverBy + 3600;
    }
    // asked again after the wait; from here on nothing waits: the limits and the insert are one step
    const held = this.standing(box, req, itemId);
    if (held !== undefined) return { expiresAt: held };
    const now = this.o.clock.now();
    const expiresAt = Math.min(
      now + this.o.config.ttlSeconds,
      orderEnds ?? Number.MAX_SAFE_INTEGER,
    );
    this.o.store.payPut(box, req.orderId, itemId, req.sealed, now, expiresAt);
    return { expiresAt };
  }

  /** The payee's signature, in this order: client limit, clock, the registered key, the signature, one use of the nonce. */
  private async authorise(
    op: "fetch" | "ack",
    req: PaySigned,
    extra: Uint8Array,
    client: ClientId,
  ): Promise<string> {
    const c = this.o.config;
    // counted before anything costs: a chain read and a signature check are what an attempt is worth
    this.clientLimit("pf", client, c.fetchAttemptsPerHour);
    const skew = Math.abs(req.ts - this.o.clock.now());
    if (skew > Number(v2.MAX_PAY_INBOX_SKEW_SECONDS)) throw refused();
    let key: Uint8Array | null;
    try {
      key = await this.o.keys.accountKey(
        toBech32("qor", new Uint8Array(Buffer.from(req.payee.slice(2), "hex"))),
      );
    } catch {
      throw new ApiError("UNAVAILABLE", "the chain cannot be read right now", 30);
    }
    if (!key) throw refused();
    const now = this.o.clock.now();
    const verdict = v2.verifyPayInboxRequest({
      op,
      chainId: BigInt(c.chainId),
      payee: req.payee,
      ts: BigInt(req.ts),
      nonce: req.nonce,
      extra,
      relay: c.relayOrigin,
      signature: req.sig,
      accountPublicKey: key,
      now: BigInt(now),
    });
    if (!verdict.ok) throw refused();
    const box = this.box(req.payee);
    if (
      !this.o.store.payClaimNonce(
        box,
        Buffer.from(req.nonce).toString("hex"),
        now,
        now + NONCE_MEMORY_SECONDS,
      )
    )
      throw refused();
    // counted only for the payee's own, verified requests: a stranger who knows the address cannot use this up
    this.limit(`pb:${box}`, c.boxFetchesPerHour);
    return box;
  }

  async fetch(
    req: PaySigned & { limit: number; consume: boolean },
    client: ClientId,
  ): Promise<{ items: PayItem[]; more: boolean }> {
    const box = await this.authorise(
      "fetch",
      req,
      v2.payInboxFetchExtra(req.limit, req.consume),
      client,
    );
    this.o.store.payPurge(this.o.clock.now());
    const rows = this.o.store.payList(box, req.limit + 1);
    const items: PayItem[] = [];
    let bytes = 0;
    for (const r of rows) {
      if (items.length >= req.limit || bytes + r.sealed.length > PAY_MAX_ANSWER_BYTES) break;
      bytes += r.sealed.length;
      items.push({
        orderId: r.orderId,
        sealed: Buffer.from(r.sealed).toString("base64url"),
        itemId: r.itemId,
        at: r.at,
      });
    }
    const more = rows.length > items.length;
    if (req.consume) for (const i of items) this.o.store.payDelete(box, i.itemId, i.orderId);
    return { items, more };
  }

  async ack(
    req: PaySigned & { itemIds: string[] },
    client: ClientId,
  ): Promise<{ deleted: number }> {
    let extra: Uint8Array;
    try {
      extra = v2.payInboxAckExtra(req.itemIds.map((h) => new Uint8Array(Buffer.from(h, "hex"))));
    } catch {
      throw new ApiError("BAD_REQUEST", "itemIds names 1 to 50 distinct items");
    }
    const box = await this.authorise("ack", req, extra, client);
    let deleted = 0;
    for (const id of req.itemIds) deleted += this.o.store.payDelete(box, id);
    return { deleted };
  }

  purge(): void {
    const now = this.o.clock.now();
    this.o.store.payPurge(now);
    this.windows.gc(now, 3600);
  }
}
