// At-least-once delivery of download/expiry events to the relay, which turns them into mail to the sender. Events carry
// a blob id, a kind and a time: no token, no address, no IP. The body is signed with HMAC-SHA-256 over
// "<timestamp>.<body>", so the relay can check who sent it and refuse a replay outside a short window.

import type { Clock, Metrics } from "@liro/service-kit";
import { hmacHex } from "@liro/service-kit";
import type { GatewayStore } from "./store.js";

export interface OutboxOptions {
  url: string;
  secret: string;
  /** Stable id of this gateway instance: the relay deduplicates on (gatewayId, seq). */
  gatewayId: string;
  store: GatewayStore;
  clock: Clock;
  fetch?: typeof fetch;
  metrics?: Metrics;
  batch?: number;
}

export async function deliverOutbox(
  o: OutboxOptions,
): Promise<{ delivered: number; failed: boolean }> {
  const events = await o.store.pendingEvents(o.batch ?? 100);
  o.metrics?.set("liro_gateway_outbox_pending", events.length);
  if (events.length === 0) return { delivered: 0, failed: false };
  const ts = String(o.clock.now());
  const body = JSON.stringify({ gatewayId: o.gatewayId, events });
  try {
    const res = await (o.fetch ?? fetch)(o.url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-liro-timestamp": ts,
        "x-liro-signature": hmacHex(o.secret, `${ts}.${body}`),
      },
      body,
      // a redirect target must never receive a signed body: fail instead of following it
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    await res.body?.cancel().catch(() => {}); // free the socket
    if (!res.ok) throw new Error("rejected");
  } catch {
    o.metrics?.inc("liro_gateway_outbox_failures_total");
    return { delivered: 0, failed: true }; // stays pending; the next tick retries
  }
  await o.store.markDelivered(
    events.map((e) => e.seq),
    o.clock.now(),
  );
  o.metrics?.inc("liro_gateway_outbox_delivered_total", undefined, events.length);
  return { delivered: events.length, failed: false };
}
