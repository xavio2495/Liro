import { randomBytes } from "node:crypto";
import { getConnInfo } from "@hono/node-server/conninfo";
import { ApiError, type ClientId, Metrics, readJsonBody, resolveClient } from "@liro/service-kit";
import type { Context } from "hono";
import { Hono } from "hono";
import type { AnchorService } from "./anchor.js";
import type { AnonAdmission } from "./anon-admission.js";
import type { SponsorConfig } from "./config.js";
import type { OnboardService } from "./onboard.js";
import type { ReceiptService } from "./receipts.js";

export interface SponsorAppDeps {
  onboard: OnboardService;
  /** Present when the sponsor submits anchors (it holds the RELAYER role). */
  anchor?: AnchorService;
  /** Present when anchoring is on: access receipts are batched and anchored hourly. */
  receipts?: ReceiptService;
  config: SponsorConfig;
  /** The sponsor's own address (the `fee.granter` a client must set); shown in /v1/config. */
  granterAddress: string;
  metrics?: Metrics;
  /** Anonymous-drop admission (a proof-of-work challenge per anchor request) and the numbers /v1/config shows. */
  anon?: AnonAdmission;
  anchorInfo?: {
    relayerAddress: string;
    maxPerDay: number;
    perClientPerDay: number;
    maxQueued: number;
  };
  /** Readiness (/readyz): resolves when what the service needs to do its work (its databases) answers. */
  ready?: () => void | Promise<void>;
  peerAddress?: (c: Context) => string | undefined;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export function createSponsorApp(d: SponsorAppDeps): Hono {
  const app = new Hono();
  const { onboard, config } = d;
  const metrics = d.metrics ?? new Metrics();
  const origins = new Set(config.allowedOrigins);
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
        h.set("access-control-allow-methods", "GET, POST, OPTIONS");
        h.set("access-control-allow-headers", "content-type");
        h.set("access-control-max-age", "600");
      }
      return new Response(null, { status: 204, headers: h });
    }
    await next();
    metrics.inc("liro_sponsor_http_requests_total", {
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
      metrics.inc("liro_sponsor_errors_total", { code: err.code });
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
  app.get("/readyz", async (c) => {
    try {
      await d.ready?.();
      return c.body(null, 204);
    } catch {
      return c.body(null, 503);
    }
  });

  app.get("/v1/config", (c) =>
    c.json({
      granter: d.granterAddress,
      allowance: config.onboard.allowance,
      allowedMsgs: config.onboard.allowance === "restricted" ? config.onboard.allowedMsgs : [],
      spendLimitUqor: config.onboard.spendLimitUqor,
      ttl: config.onboard.ttl,
      powRequired: onboard.powEnabled,
      // what anchoring asks of a client, so the page needs no hard-coded numbers (absent when this sponsor does not anchor)
      ...(d.anchor && d.anchorInfo
        ? {
            anchoring: {
              relayerAddress: d.anchorInfo.relayerAddress,
              maxOpsPerDay: d.anchorInfo.maxPerDay,
              perClientPerDay: d.anchorInfo.perClientPerDay,
              queueLimit: d.anchorInfo.maxQueued,
              anonymousDrop: {
                powRequired: d.anon?.required ?? false,
                difficulty: d.anon?.difficulty ?? 0,
              },
              receipts: d.receipts !== undefined,
            },
          }
        : {}),
    }),
  );
  app.get("/v1/pow", (c) => c.json(onboard.issuePow()));

  app.post("/v1/onboard", async (c) => {
    const body = await readJsonBody(c.req.raw);
    if (typeof body !== "object" || body === null || Array.isArray(body))
      throw new ApiError("BAD_REQUEST", "request must be an object");
    const o = body as Record<string, unknown>;
    for (const k of Object.keys(o))
      if (k !== "address" && k !== "pow") throw new ApiError("BAD_REQUEST", `unknown field "${k}"`);
    if (typeof o.address !== "string")
      throw new ApiError("BAD_REQUEST", "address must be a string");
    let pow: { challenge: string; x: string } | undefined;
    if (o.pow !== undefined) {
      const p = o.pow as Record<string, unknown>;
      if (
        typeof p !== "object" ||
        p === null ||
        typeof p.challenge !== "string" ||
        typeof p.x !== "string" ||
        p.challenge.length > 256 ||
        p.x.length > 64
      ) {
        throw new ApiError("BAD_REQUEST", "pow is invalid");
      }
      pow = { challenge: p.challenge, x: p.x };
    }
    return c.json(await onboard.request(o.address, clientOf(c), pow), 202);
  });
  app.get("/v1/onboard/:address", (c) => c.json(onboard.status(c.req.param("address"))));
  app.post("/v1/onboard/:address/done", async (c) =>
    c.json(await onboard.done(c.req.param("address")), 202),
  );

  const { anchor } = d;
  if (anchor) {
    // a proof-of-work challenge for an anonymous signer (a public drop room has no account to rate-limit)
    app.get("/v1/anchor/pow", (c) => {
      if (!d.anon) return c.json({ error: { code: "NOT_FOUND", message: "not found" } }, 404);
      return c.json(d.anon.issue());
    });
    // the envelope travels as base64url inside the JSON body: a few hundred KiB at most
    app.post("/v1/anchor", async (c) => {
      const body = await readJsonBody(c.req.raw, 2 * 1024 * 1024);
      return c.json(await anchor.enqueue(body, clientOf(c)), 202);
    });
    app.get("/v1/status/:id", (c) => c.json(anchor.status(c.req.param("id"))));
  }

  const { receipts } = d;
  if (receipts) {
    // up to 256 receipts (4.8 KB each) plus the cards (up to 13 KB) and device lists they name, once each
    app.post("/v1/receipts", async (c) => {
      const body = await readJsonBody(c.req.raw, 4 * 1024 * 1024);
      const r = await receipts.submit(body, clientOf(c));
      // nothing accepted and something refused: not a "202 queued"
      return c.json(r, r.accepted + r.duplicate === 0 && r.rejected.length > 0 ? 422 : 202);
    });
    app.get("/v1/receipts/:leaf/proof", (c) => c.json(receipts.proof(c.req.param("leaf"))));
  }

  return app;
}
