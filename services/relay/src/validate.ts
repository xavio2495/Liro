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
  /** For withdrawn and restored: the kind of report. */
  detail?: string;
}

export function parseEvents(b: unknown): { gatewayId: string; events: GatewayEvent[] } {
  const o = rec(b, "request", ["gatewayId", "events"]);
  if (typeof o.gatewayId !== "string" || !/^[A-Za-z0-9_.-]{1,64}$/.test(o.gatewayId))
    return bad("gatewayId is invalid");
  if (!Array.isArray(o.events) || o.events.length > 500)
    return bad("events must be a list of at most 500");
  const events = o.events.map((e) => {
    const r = rec(e, "event", ["seq", "kind", "blobId", "at", "watch", "detail"]);
    if (!Number.isSafeInteger(r.seq) || (r.seq as number) < 1) return bad("event.seq is invalid");
    if (typeof r.kind !== "string" || r.kind.length > 16) return bad("event.kind is invalid");
    if (typeof r.blobId !== "string" || !/^[a-z2-7]{26}$/.test(r.blobId))
      return bad("event.blobId is invalid");
    if (!Number.isSafeInteger(r.at)) return bad("event.at is invalid");
    if (r.watch !== null && (typeof r.watch !== "string" || !/^[0-9a-f]{64}$/.test(r.watch)))
      return bad("event.watch is invalid");
    if (
      r.detail !== undefined &&
      (typeof r.detail !== "string" || !REPORT_KINDS.includes(r.detail))
    )
      return bad("event.detail is invalid");
    return {
      seq: r.seq as number,
      kind: r.kind,
      blobId: r.blobId,
      at: r.at as number,
      watch: r.watch as string | null,
      ...(r.detail !== undefined ? { detail: r.detail as string } : {}),
    };
  });
  return { gatewayId: o.gatewayId, events };
}

export interface AlertIn {
  kind: string;
  severity: "info" | "warning" | "critical";
  message: string;
  roomId?: string;
  seq?: number;
  block?: number;
}

export function parseAlert(b: unknown): AlertIn {
  const o = rec(b, "alert", ["kind", "severity", "message", "roomId", "seq", "block"]);
  if (typeof o.kind !== "string" || !/^[a-z][a-z_]{0,39}$/.test(o.kind))
    return bad("kind is invalid");
  if (o.severity !== "info" && o.severity !== "warning" && o.severity !== "critical")
    return bad("severity is invalid");
  if (typeof o.message !== "string" || o.message.length < 1 || o.message.length > 400)
    return bad("message must be 1 to 400 characters");
  // a mail body: printable text on one line (no control characters, so nothing can add headers or lines)
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(o.message))
    return bad("message must be one line of plain text");
  const out: AlertIn = { kind: o.kind, severity: o.severity, message: o.message };
  if (o.roomId !== undefined) {
    if (typeof o.roomId !== "string" || !/^[0-9a-f]{64}$/.test(o.roomId))
      return bad("roomId is invalid");
    out.roomId = o.roomId;
  }
  for (const k of ["seq", "block"] as const) {
    const v = o[k];
    if (v === undefined) continue;
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) return bad(`${k} is invalid`);
    out[k] = v;
  }
  return out;
}

export const REPORT_KINDS = ["illegal", "spam", "phishing", "other"];

/** An abuse report is only a document id and a kind: no free text (it would be a phishing vector and a privacy risk). */
export function parseAbuse(b: unknown): { docId: string; kind: string } {
  const o = rec(b, "report", ["docId", "kind"]);
  if (typeof o.docId !== "string" || !/^[0-9a-f]{64}$/.test(o.docId))
    return bad("docId must be 64 lowercase hex characters");
  if (typeof o.kind !== "string" || !REPORT_KINDS.includes(o.kind))
    return bad(`kind must be one of ${REPORT_KINDS.join(", ")}`);
  return { docId: o.docId, kind: o.kind };
}

/** A request to be found by email: the address (the account), the email and, once the code arrived, the code and the account's signed consent. */
export function parseEmailBinding(
  b: unknown,
  withCode: boolean,
): { email: string; address: string; code?: string; consent?: string } {
  const o = rec(
    b,
    "request",
    withCode ? ["email", "address", "code", "consent"] : ["email", "address"],
  );
  if (typeof o.address !== "string" || o.address.length > 90) return bad("address is invalid");
  const out: { email: string; address: string; code?: string; consent?: string } = {
    email: normaliseEmail(o.email),
    address: o.address,
  };
  if (withCode) {
    if (typeof o.code !== "string" || !/^\d{6}$/.test(o.code)) return bad("code is invalid");
    if (typeof o.consent !== "string" || o.consent.length > 12_000)
      return bad("consent is invalid");
    out.code = o.code;
    out.consent = o.consent;
  }
  return out;
}

export function parseEmailWithdraw(b: unknown): { email: string; code: string } {
  const o = rec(b, "request", ["email", "code"]);
  if (typeof o.code !== "string" || !/^\d{6}$/.test(o.code)) return bad("code is invalid");
  return { email: normaliseEmail(o.email), code: o.code };
}

// ---- the paid-access request mailbox ----
const PAYEE = /^0x[0-9a-f]{40}$/;
const ORDER_ID = /^0x[0-9a-f]{64}$/;

/** Canonical base64url of `min` to `max` bytes. */
function b64Bytes(v: unknown, what: string, min: number, max: number): Uint8Array {
  if (typeof v !== "string" || v.length > Math.ceil((max * 4) / 3) || !/^[A-Za-z0-9_-]+$/.test(v))
    return bad(`${what} must be base64url of ${min} to ${max} bytes`);
  const b = new Uint8Array(Buffer.from(v, "base64url"));
  if (b.length < min || b.length > max || Buffer.from(b).toString("base64url") !== v)
    return bad(`${what} must be base64url of ${min} to ${max} bytes`);
  return b;
}

const payee = (v: unknown): string =>
  typeof v === "string" && PAYEE.test(v) ? v : bad("payee must be 0x and 40 lowercase hex");

export function parsePayPost(
  b: unknown,
  chainId: number,
  size: { min: number; max: number },
): { payee: string; orderId: string; sealed: Uint8Array; pow?: { challenge: string; x: string } } {
  const o = rec(b, "request", ["payee", "orderId", "sealed", "pow", "chainId"]);
  // a client may say which chain it means (the signer's answer carries it): a request for another one is refused
  if (o.chainId !== undefined && o.chainId !== chainId)
    return bad("this relay serves another chain");
  if (typeof o.orderId !== "string" || !ORDER_ID.test(o.orderId))
    return bad("orderId must be 0x and 64 lowercase hex");
  let pow: { challenge: string; x: string } | undefined;
  if (o.pow !== undefined) {
    const p = rec(o.pow, "pow", ["challenge", "x"]);
    if (
      typeof p.challenge !== "string" ||
      typeof p.x !== "string" ||
      p.challenge.length > 256 ||
      p.x.length > 64
    )
      return bad("pow is invalid");
    pow = { challenge: p.challenge, x: p.x };
  }
  return {
    payee: payee(o.payee),
    orderId: o.orderId,
    sealed: b64Bytes(o.sealed, "sealed", size.min, size.max),
    ...(pow ? { pow } : {}),
  };
}

function signed(o: Record<string, unknown>): {
  payee: string;
  ts: number;
  nonce: Uint8Array;
  sig: Uint8Array;
} {
  if (typeof o.ts !== "number" || !Number.isSafeInteger(o.ts) || o.ts < 0)
    return bad("ts must be Unix seconds");
  if (typeof o.nonce !== "string" || !/^[0-9a-f]{32}$/.test(o.nonce))
    return bad("nonce must be 32 lowercase hex");
  return {
    payee: payee(o.payee),
    ts: o.ts,
    nonce: new Uint8Array(Buffer.from(o.nonce, "hex")),
    sig: b64Bytes(o.sig, "sig", 4627, 4627),
  };
}

export function parsePayFetch(b: unknown) {
  const o = rec(b, "request", ["payee", "ts", "nonce", "sig", "limit", "consume"]);
  const limit = o.limit ?? 50;
  const consume = o.consume ?? false;
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 50)
    return bad("limit is 1 to 50");
  if (typeof consume !== "boolean") return bad("consume is true or false");
  return { ...signed(o), limit, consume };
}

export function parsePayAck(b: unknown) {
  const o = rec(b, "request", ["payee", "ts", "nonce", "sig", "itemIds"]);
  const ids = o.itemIds;
  if (
    !Array.isArray(ids) ||
    ids.length < 1 ||
    ids.length > 50 ||
    !ids.every((i) => typeof i === "string" && /^[0-9a-f]{64}$/.test(i))
  )
    return bad("itemIds is a list of 1 to 50 item ids (64 lowercase hex)");
  return { ...signed(o), itemIds: ids as string[] };
}
