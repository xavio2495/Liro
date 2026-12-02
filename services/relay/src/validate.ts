import { ApiError } from "@liro/service-kit";

const bad = (m: string): never => {
  throw new ApiError("BAD_REQUEST", m);
};

function rec(v: unknown, what: string, allowed: readonly string[]): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v))
    return bad(`${what} must be an object`);
  const o = v as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!allowed.includes(k)) bad(`${what}: unknown field "${k}"`);
  return o;
}

/** A conservative address check: one @, a dotted host, no spaces, quotes, angle brackets or control characters. */
export function normaliseEmail(raw: unknown): string {
  if (typeof raw !== "string") return bad("email must be a string");
  const e = raw.trim().toLowerCase();
  if (
    e.length > 254 ||
    !/^[a-z0-9._+-]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/.test(e) ||
    e.includes("..") ||
    e.startsWith(".") ||
    e.split("@")[0]?.endsWith(".")
  ) {
    return bad("email address is not valid");
  }
  return e;
}

export const parseVerify = (b: unknown): { email: string } => ({
  email: normaliseEmail(rec(b, "request", ["email"]).email),
});

export function parseConfirm(b: unknown): { email: string; code: string } {
  const o = rec(b, "request", ["email", "code"]);
  if (typeof o.code !== "string" || !/^\d{6}$/.test(o.code)) return bad("code must be 6 digits");
  return { email: normaliseEmail(o.email), code: o.code };
}

export interface NotifyRequest {
  recipients: string[];
  linkUrl: string;
  mode: "password";
}

export function parseNotify(b: unknown, max: number): NotifyRequest {
  // `note` is deliberately not accepted: free text in a relay-sent mail leaks content and enables phishing.
  const o = rec(b, "request", ["recipients", "linkUrl", "mode"]);
  if (o.mode !== "password") {
    return bad(
      'mode must be "password": the relay never carries a link key, so only password links may be mailed',
    );
  }
  if (!Array.isArray(o.recipients) || o.recipients.length === 0 || o.recipients.length > max) {
    return bad(`recipients must have 1 to ${max} addresses`);
  }
  const recipients = [...new Set(o.recipients.map(normaliseEmail))];
  if (typeof o.linkUrl !== "string" || o.linkUrl.length > 300) return bad("linkUrl is invalid");
  return { recipients, linkUrl: o.linkUrl, mode: "password" };
}

export function parseWatch(b: unknown): {
  blobId: string;
  watchToken: string;
  events: ("download" | "expiring")[];
} {
  const o = rec(b, "request", ["blobId", "watchToken", "events"]);
  if (typeof o.watchToken !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(o.watchToken))
    return bad("watchToken is invalid");
  if (typeof o.blobId !== "string" || !/^[a-z2-7]{26}$/.test(o.blobId))
    return bad("blobId is invalid");
  if (
    !Array.isArray(o.events) ||
    o.events.length === 0 ||
    o.events.some((e) => e !== "download" && e !== "expiring")
  ) {
    return bad('events must list "download" and/or "expiring"');
  }
  return {
    blobId: o.blobId,
    watchToken: o.watchToken,
    events: [...new Set(o.events)] as ("download" | "expiring")[],
  };
}

export interface GatewayEvent {
  seq: number;
  kind: string;
  blobId: string;
  at: number;
  /** The blob's watch verifier, or null when it has none. */
  watch: string | null;
}

export function parseEvents(b: unknown): { gatewayId: string; events: GatewayEvent[] } {
  const o = rec(b, "request", ["gatewayId", "events"]);
  if (typeof o.gatewayId !== "string" || !/^[A-Za-z0-9_.-]{1,64}$/.test(o.gatewayId))
    return bad("gatewayId is invalid");
  if (!Array.isArray(o.events) || o.events.length > 500)
    return bad("events must be a list of at most 500");
  const events = o.events.map((e) => {
    const r = rec(e, "event", ["seq", "kind", "blobId", "at", "watch"]);
    if (!Number.isSafeInteger(r.seq) || (r.seq as number) < 1) return bad("event.seq is invalid");
    if (typeof r.kind !== "string" || r.kind.length > 16) return bad("event.kind is invalid");
    if (typeof r.blobId !== "string" || !/^[a-z2-7]{26}$/.test(r.blobId))
      return bad("event.blobId is invalid");
    if (!Number.isSafeInteger(r.at)) return bad("event.at is invalid");
    if (r.watch !== null && (typeof r.watch !== "string" || !/^[0-9a-f]{64}$/.test(r.watch)))
      return bad("event.watch is invalid");
    return {
      seq: r.seq as number,
      kind: r.kind,
      blobId: r.blobId,
      at: r.at as number,
      watch: r.watch as string | null,
    };
  });
  return { gatewayId: o.gatewayId, events };
}
