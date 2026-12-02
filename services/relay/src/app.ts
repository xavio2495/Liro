// HTTP layer of the relay. Handlers parse, authenticate the capability and call the service.
import { randomBytes } from "node:crypto";
import { getConnInfo } from "@hono/node-server/conninfo";
import {
  ApiError,
  bearerOf,
  type ClientId,
  Metrics,
  readJsonBody,
  resolveClient,
} from "@liro/service-kit";
import type { Context } from "hono";
import { Hono } from "hono";
import type { RelayConfig } from "./config.js";
import type { Directory } from "./directory.js";
import type { RelayService } from "./service.js";
import {
  parseAlert,
  parseConfirm,
  parseEvents,
  parseNotify,
  parseVerify,
  parseWatch,
} from "./validate.js";

export interface RelayAppDeps {
  service: RelayService;
  directory?: Directory;
  config: RelayConfig;
  metrics?: Metrics;
  /** Test hook: the caller's socket address. */
  peerAddress?: (c: Context) => string | undefined;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

const MAX_WEBHOOK_BYTES = 256 * 1024;

export function createRelayApp(d: RelayAppDeps): Hono {
  const app = new Hono();
  const { service, config } = d;
  const metrics = d.metrics ?? new Metrics();
  const origins = new Set(config.appOrigins);
  const peerOf =
    d.peerAddress ??
    ((c: Context) => {
      try {
        return getConnInfo(c).remote.address;
      } catch {
        return undefined;
      }
    });
  const clientOf = (c: Context): ClientId =>
    resolveClient(peerOf(c), c.req.header("x-forwarded-for"), config.trustedCidrs);

  app.use("*", async (c, next) => {
    const reqId = randomBytes(8).toString("hex");
    const origin = c.req.header("origin");
    const allowed = origin !== undefined && origins.has(origin);
    if (c.req.method === "OPTIONS") {
      const h = new Headers({ "x-liro-request-id": reqId, vary: "Origin" });
      if (allowed && origin) {
        h.set("access-control-allow-origin", origin);
        h.set("access-control-allow-methods", "GET, POST, PUT, OPTIONS");
        h.set("access-control-allow-headers", "authorization, content-type");
        h.set("access-control-max-age", "600");
      }
      return new Response(null, { status: 204, headers: h });
    }
    await next();
    metrics.inc("liro_relay_http_requests_total", {
      route: c.req.routePath === "/*" ? "unmatched" : c.req.routePath,
      method: c.req.method,
      status: `${Math.floor(c.res.status / 100)}xx`,
    });
    const r = c.res;
    r.headers.set("x-liro-request-id", reqId);
    r.headers.set("x-content-type-options", "nosniff");
    r.headers.set("referrer-policy", "no-referrer");
    r.headers.set("cache-control", "no-store");
    r.headers.append("vary", "Origin");
    if (allowed && origin) r.headers.set("access-control-allow-origin", origin);
  });

  app.onError((err, c) => {
    if (err instanceof ApiError) {
      metrics.inc("liro_relay_errors_total", { code: err.code });
      return c.json(
        {
          error: {
            code: err.code,
            message: err.message,
            ...(err.retryAfter !== undefined ? { retryAfter: err.retryAfter } : {}),
          },
        },
        err.status as 400,
        err.retryAfter !== undefined ? { "retry-after": String(err.retryAfter) } : {},
      );
    }
    d.log?.("unhandled_error", { name: err instanceof Error ? err.name : "unknown" });
    return c.json({ error: { code: "INTERNAL", message: "internal error" } }, 500);
  });
  app.notFound((c) => c.json({ error: { code: "NOT_FOUND", message: "not found" } }, 404));

  app.get("/healthz", (c) => c.body(null, 204));

  // The same answer whether or not a mail went out, so the endpoint does not confirm which addresses exist.
  app.post("/v1/senders/verify", async (c) => {
    const { email } = parseVerify(await readJsonBody(c.req.raw));
    await service.requestCode(email, clientOf(c));
    return c.json({ sent: true }, 202);
  });
  app.post("/v1/senders/confirm", async (c) => {
    const { email, code } = parseConfirm(await readJsonBody(c.req.raw));
    return c.json(await service.confirm(email, code));
  });
  app.post("/v1/transfers/notify", async (c) => {
    const token = bearerOf(c.req.raw.headers);
    const req = parseNotify(await readJsonBody(c.req.raw), config.limits.maxRecipients);
    return c.json(await service.notify(token, req), 202);
  });
  app.post("/v1/watch", async (c) => {
    service.watch(bearerOf(c.req.raw.headers), parseWatch(await readJsonBody(c.req.raw)));
    return c.body(null, 204);
  });

  // The opt-in card directory. Publishing a card is the opt-in; reading is open and never says more than "not found".
  if (d.directory) {
    const dir = d.directory;
    app.get("/v1/directory/:addr", (c) => c.json(dir.get(c.req.param("addr"), clientOf(c))));
    app.put("/v1/directory/:addr", async (c) => {
      const body = await readJsonBody(c.req.raw, 96 * 1024);
      return c.json(await dir.put(c.req.param("addr"), body, clientOf(c)));
    });
  }

  // From the gateway only: signed with the shared secret over "<timestamp>.<raw body>".
  app.post("/v1/internal/events", async (c) => {
    const declared = c.req.header("content-length");
    if (declared !== undefined && Number(declared) > MAX_WEBHOOK_BYTES)
      throw new ApiError("TOO_LARGE", "body is too large");
    const raw = await c.req.text();
    if (raw.length > MAX_WEBHOOK_BYTES) throw new ApiError("TOO_LARGE", "body is too large");
    const r = service.ingest(
      raw,
      c.req.header("x-liro-timestamp") ?? null,
      c.req.header("x-liro-signature") ?? null,
      parseEvents,
    );
    return c.json(r);
  });

  // From the indexer and the sponsor: operator alerts, signed with their own shared secret.
  app.post("/v1/internal/alerts", async (c) => {
    const declared = c.req.header("content-length");
    if (declared !== undefined && Number(declared) > 8 * 1024)
      throw new ApiError("TOO_LARGE", "body is too large");
    const raw = await c.req.text();
    if (raw.length > 8 * 1024) throw new ApiError("TOO_LARGE", "body is too large");
    return c.json(
      await service.alert(
        raw,
        c.req.header("x-liro-timestamp") ?? null,
        c.req.header("x-liro-signature") ?? null,
        parseAlert,
      ),
      202,
    );
  });

  return app;
}
