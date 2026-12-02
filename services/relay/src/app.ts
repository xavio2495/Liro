// HTTP layer of the relay. Handlers parse, authenticate the capability and call the service.
import { randomBytes } from "node:crypto";
import { getConnInfo } from "@hono/node-server/conninfo";
import {
  ApiError,
  bearerOf,
  type ClientId,
  Metrics,
  readCappedText,
  readJsonBody,
  resolveClient,
} from "@liro/service-kit";
import type { Context } from "hono";
import { Hono } from "hono";
import type { RelayConfig } from "./config.js";
import { assertAddress, type Directory } from "./directory.js";
import { PAY_MAX_ITEM_BYTES, PAY_MIN_ITEM_BYTES, type PayBox } from "./paybox.js";
import type { RelayService } from "./service.js";
import {
  parseAbuse,
  parseAlert,
  parseConfirm,
  parseEmailBinding,
  parseEmailWithdraw,
  parseEvents,
  parseNotify,
  parsePayAck,
  parsePayFetch,
  parsePayPost,
  parseVerify,
  parseWatch,
} from "./validate.js";

export interface RelayAppDeps {
  service: RelayService;
  directory?: Directory;
  /** The paid-access request mailbox; absent (no way to read account keys, or switched off): its routes do not exist. */
  payBox?: PayBox;
  config: RelayConfig;
  metrics?: Metrics;
  /** Readiness (/readyz): throws when the database cannot be used. */
  ready?: () => void;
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
  app.get("/readyz", (c) => {
    try {
      d.ready?.();
      return c.body(null, 204);
    } catch {
      return c.body(null, 503);
    }
  });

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
    // Being found by email is opt-in twice over: a code mailed to the address, and the account's own signed consent.
    app.get("/v1/directory/config", (c) => c.json(dir.emailConfig()));
    app.post("/v1/directory/email/verify", async (c) => {
      const { email, address } = parseEmailBinding(await readJsonBody(c.req.raw, 4096), false);
      assertAddress(address);
      await service.requestCode(email, clientOf(c));
      return c.json({ sent: true }, 202);
    });
    app.post("/v1/directory/email/confirm", async (c) => {
      const { email, address, code, consent } = parseEmailBinding(
        await readJsonBody(c.req.raw, 16 * 1024),
        true,
      );
      assertAddress(address);
      const emailHash = dir.emailHashOf(email);
      // the mailbox first (a wrong code spends an attempt), then the account's consent
      service.consumeCode(email, code as string);
      return c.json({
        emailHash,
        ...(await dir.bindEmail(address, emailHash, consent, dir.boxHashOf(email))),
      });
    });
    // Opting out: the mailbox code alone is enough (it is the mailbox the listing is about). Answers the same whether or not it was listed.
    app.post("/v1/directory/email/withdraw", async (c) => {
      const { email, code } = parseEmailWithdraw(await readJsonBody(c.req.raw, 4096));
      service.consumeCode(email, code);
      dir.unbindEmail(email);
      return c.json({ withdrawn: true });
    });
    app.get("/v1/directory/by-email/:hash", (c) =>
      c.json(dir.byEmail(c.req.param("hash"), clientOf(c))),
    );
    app.get("/v1/directory/:addr", (c) => c.json(dir.get(c.req.param("addr"), clientOf(c))));
    app.put("/v1/directory/:addr", async (c) => {
      const body = await readJsonBody(c.req.raw, 96 * 1024);
      return c.json(await dir.put(c.req.param("addr"), body, clientOf(c)));
    });
  }

  // The paid-access request mailbox: sealed bytes in, only the payee takes them out (SPEC-SERVICES §3.5).
  if (d.payBox) {
    const box = d.payBox;
    app.get("/v1/pay/config", (c) => c.json(box.describe()));
    app.get("/v1/pay/pow", (c) => c.json(box.issuePow()));
    app.post("/v1/pay/requests", async (c) => {
      const body = await readJsonBody(c.req.raw, 48 * 1024);
      const req = parsePayPost(body, box.describe().chainId, {
        min: PAY_MIN_ITEM_BYTES,
        max: PAY_MAX_ITEM_BYTES,
      });
      return c.json(await box.post(req, clientOf(c)), 201);
    });
    app.post("/v1/pay/inbox/fetch", async (c) => {
      const req = parsePayFetch(await readJsonBody(c.req.raw, 12 * 1024));
      return c.json(await box.fetch(req, clientOf(c)));
    });
    app.post("/v1/pay/inbox/ack", async (c) => {
      const req = parsePayAck(await readJsonBody(c.req.raw, 16 * 1024));
      return c.json(await box.ack(req, clientOf(c)));
    });
  }

  // Anyone may report a document: only its id and a kind are taken, and it only counts.
  app.post("/v1/abuse", async (c) => {
    const { docId, kind } = parseAbuse(await readJsonBody(c.req.raw, 1024));
    service.abuse(docId, kind, clientOf(c));
    return c.json({ received: true }, 202);
  });

  // From the gateway only: signed with the shared secret over "<timestamp>.<raw body>". The body is cut off while it is read.
  app.post("/v1/internal/events", async (c) => {
    const raw = await readCappedText(c.req.raw, MAX_WEBHOOK_BYTES);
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
    const raw = await readCappedText(c.req.raw, 8 * 1024);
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
