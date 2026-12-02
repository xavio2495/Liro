// Passes the receipts the gateway has verified on to the sponsor, which re-verifies them and batches them into the hourly
// anchor (defence in depth: the sponsor never trusts the gateway's word). Receipts wait in memory and go out together every
// couple of minutes, one request per room (the sponsor limits requests per client, and every receipt arrives from here).
// A receipt that cannot be delivered stays queued up to a cap; a restart loses the queue, which costs only a missing receipt:
// the reader's page can send the same receipt to the sponsor itself.
import { type Clock, safeMessage } from "@liro/service-kit";
import type { VerifiedReceipt } from "./receipt-gate.js";

const MAX_QUEUE = 2000;
const MAX_PER_REQUEST = 256;

export interface ForwarderOptions {
  /** The sponsor's receipts endpoint. */
  url: string;
  fetchImpl?: typeof fetch;
  clock?: Clock;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

interface Queued extends VerifiedReceipt {
  /** The manifest of the document the receipt is for (base64url), so the sponsor can check the content. */
  manifest: string | null;
}

export class ReceiptForwarder {
  private queue: Queued[] = [];
  constructor(private readonly o: ForwarderOptions) {
    const u = new URL(o.url);
    if (u.protocol !== "https:" && u.hostname !== "localhost" && u.hostname !== "127.0.0.1")
      throw new Error("the receipt forward URL must be https");
    if (u.username || u.password)
      throw new Error("the receipt forward URL must not carry credentials");
  }

  get size(): number {
    return this.queue.length;
  }

  add(v: VerifiedReceipt, manifest: string | null): void {
    this.queue.push({ ...v, manifest });
    if (this.queue.length > MAX_QUEUE) this.queue.splice(0, this.queue.length - MAX_QUEUE);
  }

  /** Sends what is queued, a request per room and per 256 receipts. A failed request keeps its receipts for the next pass. */
  async flush(): Promise<{ sent: number; kept: number }> {
    const batch = this.queue;
    this.queue = [];
    const byRoom = new Map<string, Queued[]>();
    for (const q of batch) byRoom.set(q.roomId, [...(byRoom.get(q.roomId) ?? []), q]);
    let sent = 0;
    const keep: Queued[] = [];
    for (const [roomId, items] of byRoom) {
      for (let i = 0; i < items.length; i += MAX_PER_REQUEST) {
        const part = items.slice(i, i + MAX_PER_REQUEST);
        const ok = await this.post(roomId, part);
        if (ok) sent += part.length;
        else keep.push(...part);
      }
    }
    this.queue = [...keep, ...this.queue].slice(-MAX_QUEUE);
    return { sent, kept: this.queue.length };
  }

  private async post(roomId: string, items: Queued[]): Promise<boolean> {
    const lists = new Map<string, string>(); // one list per card (the newest the gateway saw is the last one)
    for (const q of items) lists.set(q.card, q.list);
    const body = {
      roomId,
      receipts: items.map((q) => ({ receiptBytes: q.receipt })),
      cards: [...new Set(items.map((q) => q.card))],
      lists: [...new Set(lists.values())],
      rotations: [...new Set(items.flatMap((q) => q.rotations))],
      manifests: [...new Set(items.flatMap((q) => (q.manifest ? [q.manifest] : [])))],
    };
    try {
      const res = await (this.o.fetchImpl ?? fetch)(this.o.url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      });
      await res.body?.cancel().catch(() => {});
      // 202: taken. 400 and 422: the sponsor refused them for good (waiting does not help): drop. 409 (the room is paused or
      // has moved) and 429 and 5xx pass: keep them for the next pass, a pause is when the audit matters most.
      if (res.ok || res.status === 422 || res.status === 400) return true;
      this.o.log?.("receipt_forward_refused", { status: res.status });
      return res.status !== 409 && res.status !== 429 && res.status < 500;
    } catch (e) {
      this.o.log?.("receipt_forward_failed", { error: safeMessage(e, 80) });
      return false;
    }
  }
}
