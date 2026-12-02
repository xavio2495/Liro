// Operator alerts that leave a service: a small signed JSON post to the relay, which mails them. The body carries public
// facts only (a room id, an address, a number), never a key or a plaintext. Signed like the gateway's events:
// HMAC-SHA-256 over "<timestamp>.<raw body>" with a secret both ends hold.
import { type Clock, systemClock } from "./clock.js";
import { hmacHex } from "./crypto.js";
import { oneLine } from "./scrub.js";

export type AlertSeverity = "info" | "warning" | "critical";

export interface AlertPayload {
  /** Stable name of what happened (lower-case letters and underscores). */
  kind: string;
  severity: AlertSeverity;
  /** One line, public data only. */
  message: string;
  roomId?: string;
  seq?: number;
  block?: number;
}

export class RelayAlertSink {
  constructor(
    private readonly url: string,
    private readonly secret: string,
    private readonly o: { fetchImpl?: typeof fetch; clock?: Clock; allowHttp?: boolean } = {},
  ) {
    const u = new URL(url);
    if (u.protocol !== "https:" && !(o.allowHttp && u.protocol === "http:"))
      throw new Error("the alert relay must be https");
    if (u.username || u.password) throw new Error("the alert relay must not carry credentials");
    if (secret.length < 32) throw new Error("the alert secret must be at least 32 characters");
  }

  async send(alert: AlertPayload): Promise<void> {
    // a message built from an error text may span lines or carry control characters: it leaves as one plain line
    const body = JSON.stringify({ ...alert, message: oneLine(alert.message, 400) });
    const ts = String((this.o.clock ?? systemClock).now());
    const res = await (this.o.fetchImpl ?? fetch)(this.url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-liro-timestamp": ts,
        "x-liro-signature": hmacHex(this.secret, `${ts}.${body}`),
      },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(8_000),
    });
    await res.body?.cancel().catch(() => {});
    if (!res.ok) throw new Error(`the relay answered ${res.status}`);
  }
}
