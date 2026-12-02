// The operator's takedown path (SPEC-SERVICES §3.4): a PRIVATE listener (never the public port), every request signed with an
// operator secret that nothing else uses (HMAC-SHA-256 over "<timestamp>.<raw body>", a short window, once only). It takes a
// document down (its blobs stop being served, its registrations are hidden, the sender is told through the watch token) or
// lifts that again. Nothing is deleted: this is an availability control, not erasure, and the host never reads content.
import { ApiError, type Clock, hmacHex, readCappedText, safeEqual } from "@liro/service-kit";
import { Hono } from "hono";
import type { GatewayStore } from "./store.js";

const KINDS = ["illegal", "spam", "phishing", "other"] as const;
const HEX64 = /^[0-9a-f]{64}$/;
const WINDOW = 300;

export interface AdminDeps {
  store: Pick<GatewayStore, "takedownDoc" | "restoreDoc">;
  secret: string;
  clock: Clock;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export function createAdminApp(d: AdminDeps): Hono {
  const app = new Hono();
  const seen = new Map<string, number>();
  app.onError((err, c) => {
    if (err instanceof ApiError)
      return c.json({ error: { code: err.code, message: err.message } }, err.status as 400);
    return c.json({ error: { code: "INTERNAL", message: "internal error" } }, 500);
  });
  app.notFound((c) => c.json({ error: { code: "NOT_FOUND", message: "not found" } }, 404));

  app.post("/v1/admin/takedown", async (c) => {
    const raw = await readCappedText(c.req.raw, 4 * 1024);
    const now = d.clock.now();
    const ts = c.req.header("x-liro-timestamp") ?? "";
    const sig = c.req.header("x-liro-signature") ?? "";
    if (!/^\d{1,12}$/.test(ts) || Math.abs(now - Number(ts)) > WINDOW)
      throw new ApiError("UNAUTHORIZED", "stale or missing timestamp");
    if (!safeEqual(hmacHex(d.secret, `${ts}.${raw}`), sig))
      throw new ApiError("UNAUTHORIZED", "bad signature");
    for (const [k, at] of seen) if (now - at > 2 * WINDOW) seen.delete(k);
    if (seen.has(sig)) throw new ApiError("CONFLICT", "this request was already received");
    seen.set(sig, now);
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      throw new ApiError("BAD_REQUEST", "body is not valid JSON");
    }
    const o = body as Record<string, unknown>;
    if (typeof body !== "object" || body === null || Array.isArray(body))
      throw new ApiError("BAD_REQUEST", "request must be an object");
    for (const k of Object.keys(o))
      if (k !== "docId" && k !== "action" && k !== "kind")
        throw new ApiError("BAD_REQUEST", `unknown field "${k}"`);
    if (typeof o.docId !== "string" || !HEX64.test(o.docId))
      throw new ApiError("BAD_REQUEST", "docId must be 64 lowercase hex characters");
    if (o.action !== "withdraw" && o.action !== "restore")
      throw new ApiError("BAD_REQUEST", 'action must be "withdraw" or "restore"');
    if (o.action === "withdraw" && !KINDS.includes(o.kind as (typeof KINDS)[number]))
      throw new ApiError("BAD_REQUEST", `kind must be one of ${KINDS.join(", ")}`);
    const r =
      o.action === "withdraw"
        ? await d.store.takedownDoc(o.docId, o.kind as string, now)
        : await d.store.restoreDoc(o.docId, now);
    d.log?.("takedown", { action: o.action, blobs: r.blobs, docs: r.docs });
    return c.json(r);
  });
  return app;
}
