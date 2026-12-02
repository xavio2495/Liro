// The receipt gate (SPEC-SERVICES §2.4, `receiptGated`): in a room that requires receipts, a member's token request must carry
// the reader's signed receipt, and the gateway checks it BEFORE it mints, with the very rules the sponsor applies before it
// batches (one shared module, `@liro/receipt-check`): the receipt is canonical, recent, for THIS document and THIS content and
// a fetch; the device card is signed by a key the account had at the receipt's time and has the receipts capability; the
// account's device list, signed by such a key, names the card and is current; the receipt's own signature verifies under the
// card's receipt key. A forged receipt cannot buy a download: "every fetch through Liro's gateway is signed by the reader".
// What it proves is only that: the reader reported fetching through Liro. It does not prove they received every byte.
import { v2 } from "@liro/envelope";
import {
  type AccountKey,
  judgeKeys,
  newJudgeCache,
  periodsFor,
  type RotationTime,
} from "@liro/receipt-check";
import { ApiError, type Clock } from "@liro/service-kit";
import type { ReceiptBundle } from "./api.js";

const refused = (why: string) => new ApiError("FORBIDDEN", `the receipt was refused: ${why}`);
const unavailable = () => new ApiError("UNAVAILABLE", "the chain cannot be read right now", 30);
const dec = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "base64url"));
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

export interface ReceiptGateOptions {
  accountKey: AccountKey;
  rotationTime?: RotationTime;
  clock: Clock;
  /**
   * How far from now a receipt's time may be (seconds, both ways). A fetch receipt is signed just before the request, so the
   * gate takes a short window, unlike the sponsor (7 days: a device may hold a receipt offline). Default 300.
   */
  windowSeconds?: number;
}

/** A receipt that passed, with the bytes the sponsor needs to batch it. */
export interface VerifiedReceipt {
  roomId: string;
  receipt: string;
  card: string;
  list: string;
  rotations: string[];
}

export class ReceiptGate {
  /** Receipt bodies already used for a download, until their window is over: one receipt buys one download. */
  private readonly used = new Map<string, number>();
  constructor(private readonly o: ReceiptGateOptions) {}

  /** Throws ApiError (403 with the reason, or 503 when the chain cannot be asked); returns what passed. */
  async verify(
    b: ReceiptBundle,
    expect: { roomId: string; docId: string; contentId: string },
  ): Promise<VerifiedReceipt> {
    let receipt: v2.Receipt;
    let card: v2.DeviceCard;
    let list: v2.DeviceList;
    const certs: v2.RotationCert[] = [];
    const bytes = dec(b.receipt);
    const cardBytes = dec(b.card);
    try {
      receipt = v2.decodeReceipt(bytes);
      card = v2.decodeDeviceCard(cardBytes);
      list = v2.decodeDeviceList(dec(b.list));
      for (const r of b.rotations ?? []) certs.push(v2.decodeRotationCert(dec(r)));
    } catch {
      throw refused("malformed");
    }
    if (receipt.kind !== v2.RECEIPT_KIND.fetch) throw refused("not a fetch receipt");
    const now = this.o.clock.now();
    const window = this.o.windowSeconds ?? 300;
    if (receipt.ts + BigInt(window) < BigInt(now))
      throw refused("too_old (check the device's clock)");
    if (receipt.ts > BigInt(now + window))
      throw refused("in_the_future (check the device's clock)");
    for (const [k, until] of this.used) if (until <= now) this.used.delete(k);
    const body = hex(v2.encodeReceiptBody(receipt));
    if (this.used.has(body)) throw refused("already_used");
    // Reserved NOW, before anything is awaited: requests that arrive together with the same receipt cannot all pass the look-up
    // above. Released again if a later check refuses it, so a receipt refused for another reason can be fixed and sent again.
    this.used.set(body, now + 2 * window + 1);
    try {
      return await this.check(b, receipt, bytes, cardBytes, card, list, certs, expect);
    } catch (e) {
      this.used.delete(body);
      throw e;
    }
  }

  private async check(
    b: ReceiptBundle,
    receipt: v2.Receipt,
    bytes: Uint8Array,
    cardBytes: Uint8Array,
    card: v2.DeviceCard,
    list: v2.DeviceList,
    certs: v2.RotationCert[],
    expect: { roomId: string; docId: string; contentId: string },
  ): Promise<VerifiedReceipt> {
    if (hex(receipt.roomId) !== expect.roomId) throw refused("wrong_room");
    if (hex(receipt.docId) !== expect.docId) throw refused("wrong_document");
    if (hex(receipt.contentId) !== expect.contentId) throw refused("wrong_content");
    if (hex(v2.deviceCardHash(cardBytes)) !== hex(receipt.deviceCardHash))
      throw refused("card_mismatch");
    let periods: Awaited<ReturnType<typeof periodsFor>>;
    try {
      periods = await periodsFor(
        { accountKey: this.o.accountKey, rotationTime: this.o.rotationTime },
        card.account,
        certs.filter((c) => c.account === card.account),
      );
    } catch {
      throw unavailable();
    }
    if (!periods) throw refused("account_key_missing");
    const why = judgeKeys({
      receipt,
      bytes,
      card: { bytes: cardBytes, card },
      list,
      periods,
      now: BigInt(this.o.clock.now()),
      cache: newJudgeCache(),
    });
    if (why) throw refused(why);
    return {
      roomId: expect.roomId,
      receipt: b.receipt,
      card: b.card,
      list: b.list,
      rotations: b.rotations ?? [],
    };
  }
}
