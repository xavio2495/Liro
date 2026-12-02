// HTTP layer (Hono). Handlers only parse, authenticate the capability header and call the service.

import { randomBytes } from "node:crypto";
import { getConnInfo } from "@hono/node-server/conninfo";
import {
  ApiError,
  type ClientId,
  type Metrics,
  notFound,
  nullMetrics,
  resolveClient,
} from "@liro/service-kit";
import type { Context } from "hono";
import { Hono } from "hono";
import type { AbuseGuard } from "./abuse.js";
import type { Config } from "./config.js";
import type { DocService } from "./docs.js";
import type { GatewayService } from "./service.js";
import type { BlobStorage } from "./storage/types.js";
import {
  parseComplete,
  parseDocId,
  parseInit,
  parseParts,
  parsePatch,
  parseRegister,
  parseToken,
} from "./validate.js";

const MAX_JSON_BYTES = 64 * 1024;
/** The token request may carry a receipt bundle (a receipt, a device card, a device list and rotation certificates). */
const MAX_TOKEN_BYTES = 192 * 1024;

type FsHandler = { handleRequest(req: Request): Promise<Response> };
const hasFsHandler = (s: BlobStorage): s is BlobStorage & FsHandler =>
  typeof (s as Partial<FsHandler>).handleRequest === "function";

/** Every origin a browser must be allowed to connect to for this gateway (CSP `connect-src`). */
export function storageOrigins(cfg: Config): string[] {
  const out = new Set([new URL(cfg.publicBaseUrl).origin]);
  if (cfg.storage.kind === "s3") {
    const e = new URL(cfg.storage.endpoint);
    out.add(cfg.storage.pathStyle ? e.origin : `${e.protocol}//${cfg.storage.bucket}.${e.host}`);
  }
  return [...out];
}

async function readJson(c: Context, max = MAX_JSON_BYTES): Promise<unknown> {
  // A cross-origin page can send text/plain without a preflight; only application/json (which needs one) is accepted.
  if (!/^application\/json\s*(;.*)?$/i.test(c.req.header("content-type") ?? "")) {
    throw new ApiError("UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json");
  }
  const declared = c.req.header("content-length");
  if (declared !== undefined && Number(declared) > max)
    throw new ApiError("TOO_LARGE", "request body is too large");
  const body = c.req.raw.body;
  if (!body) throw new ApiError("BAD_REQUEST", "a JSON body is required");
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > max) {
      await reader.cancel();
      throw new ApiError("TOO_LARGE", "request body is too large");
    }
    chunks.push(value);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new ApiError("BAD_REQUEST", "body is not valid JSON");
  }
}

function bearer(c: Context): string {
  const h = c.req.header("authorization") ?? "";
  const m = /^Bearer ([A-Za-z0-9_-]{1,128})$/.exec(h);
  if (!m) throw new ApiError("UNAUTHORIZED", "a bearer capability is required");
  return m[1] as string;
}

export interface AppDeps {
  service: GatewayService;
  docs: DocService;
  guard: AbuseGuard;
  metrics?: Metrics;
  /** The socket address of the caller. Defaults to the Node socket; tests inject one. */
  peerAddress?: (c: Context) => string | undefined;
  storage: BlobStorage;
  config: Config;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

export function createApp(d: AppDeps): Hono {
  const app = new Hono();
  const { service, docs, config, guard } = d;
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
  let peersToLog = config.logPeers;
  app.use("*", async (c, next) => {
    if (peersToLog > 0 && d.log) {
      peersToLog--;
      const peer = peerOf(c) ?? "";
      d.log("peer", {
        peer,
        xff: (c.req.header("x-forwarded-for") ?? "").slice(0, 200),
        client: clientOf(c).key,
      });
    }
    await next();
  });
  /** Throttle for the cheap public endpoints. */
  const throttle = (c: Context): Promise<void> => guard.rate(clientOf(c));
  const origins = new Set(config.allowedOrigins);
  const metrics = d.metrics ?? nullMetrics;
  const log = d.log ?? (() => {});

  app.use("*", async (c, next) => {
    const reqId = randomBytes(8).toString("hex");
    const origin = c.req.header("origin");
    const allowed = origin !== undefined && origins.has(origin);
    if (c.req.method === "OPTIONS") {
      const h = new Headers({ "x-liro-request-id": reqId, vary: "Origin" });
      if (allowed && origin) {
        h.set("access-control-allow-origin", origin);
        h.set("access-control-allow-methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS");
        h.set("access-control-allow-headers", "authorization, content-type, range, x-liro-session");
        h.set("access-control-max-age", "600");
      }
      return new Response(null, { status: 204, headers: h });
    }
    await next();
    // route TEMPLATE only (never the concrete path: it holds blob and doc ids)
    metrics.inc("liro_gateway_http_requests_total", {
      route: c.req.routePath === "/*" ? "unmatched" : c.req.routePath,
      method: c.req.method,
      status: `${Math.floor(c.res.status / 100)}xx`,
    });
    const r = c.res;
    r.headers.set("x-liro-request-id", reqId);
    r.headers.set("x-content-type-options", "nosniff");
    r.headers.set("referrer-policy", "no-referrer");
    if (!r.headers.has("cache-control")) r.headers.set("cache-control", "no-store");
    r.headers.append("vary", "Origin");
    if (allowed && origin) {
      r.headers.set("access-control-allow-origin", origin);
      r.headers.set(
        "access-control-expose-headers",
        "etag, content-range, retry-after, x-liro-request-id",
      );
    }
  });

  app.onError((err, c) => {
    if (err instanceof ApiError) {
      metrics.inc("liro_gateway_errors_total", { code: err.code });
      const headers: Record<string, string> = {};
      if (err.retryAfter !== undefined) headers["retry-after"] = String(err.retryAfter);
      return c.json(
        {
          error: {
            code: err.code,
            message: err.message,
            ...(err.retryAfter !== undefined ? { retryAfter: err.retryAfter } : {}),
          },
        },
        err.status as 400,
        headers,
      );
    }
    log("unhandled_error", { name: err instanceof Error ? err.name : "unknown" });
    return c.json({ error: { code: "INTERNAL", message: "internal error" } }, 500);
  });
  app.notFound((c) => c.json({ error: { code: "NOT_FOUND", message: "not found" } }, 404));

  app.get("/healthz", (c) => c.body(null, 204));
  app.get("/readyz", async (c) => {
    try {
      await service.readiness();
      return c.body(null, 204);
    } catch {
      return c.body(null, 503);
    }
  });

  app.get("/v1/config", async (c) => {
    await throttle(c);
    return c.json(service.publicConfig(storageOrigins(config)));
  });
  app.get("/v1/pow", async (c) => {
    await throttle(c);
    const size = c.req.query("size");
    if (size !== undefined && !/^\d{1,15}$/.test(size))
      throw new ApiError("BAD_REQUEST", "bad size");
    return c.json(guard.issuePow(size === undefined ? 0 : Number(size)));
  });

  // ---- uploads ----
  app.post("/v1/uploads", async (c) =>
    c.json(await service.initUpload(parseInit(await readJson(c)), { client: clientOf(c) }), 201),
  );
  app.get("/v1/uploads/:id", async (c) =>
    c.json(await service.uploadStatus(c.req.param("id"), bearer(c))),
  );
  app.post("/v1/uploads/:id/blobs/:blobId/parts", async (c) =>
    c.json(
      await service.presignParts(
        c.req.param("id"),
        bearer(c),
        c.req.param("blobId"),
        parseParts(await readJson(c)).partNumbers,
      ),
    ),
  );
  app.post("/v1/uploads/:id/complete", async (c) => {
    const r = await service.completeUpload(
      c.req.param("id"),
      bearer(c),
      parseComplete(await readJson(c)),
    );
    return c.json(r.body, r.status);
  });
  app.delete("/v1/uploads/:id", async (c) => {
    await service.cancelUpload(c.req.param("id"), bearer(c));
    return c.body(null, 204);
  });

  // ---- blobs ----
  app.post("/v1/blobs/:blobId/token", async (c) => {
    await throttle(c);
    return c.json(
      await service.mintToken(
        c.req.param("blobId"),
        parseToken(await readJson(c, MAX_TOKEN_BYTES)),
      ),
    );
  });
  app.get("/v1/blobs/:blobId/meta", async (c) => {
    await throttle(c);
    return c.json(await service.meta(c.req.param("blobId")));
  });
  app.delete("/v1/blobs/:blobId", async (c) => {
    await service.deleteBlob(c.req.param("blobId"), bearer(c));
    return c.body(null, 204);
  });
  app.patch("/v1/blobs/:blobId", async (c) => {
    await service.patchBlob(c.req.param("blobId"), bearer(c), parsePatch(await readJson(c)));
    return c.body(null, 204);
  });

  // ---- documents by docId (SPEC-SERVICES §2.6) ----
  app.get("/v1/d/:docId", async (c) => {
    await throttle(c);
    return c.json(await docs.resolve(parseDocId(c.req.param("docId"))));
  });
  const publicBytes = (which: "envelope" | "roster") => async (c: Context) => {
    await throttle(c);
    const q = c.req.query("epoch");
    if (q !== undefined && !/^\d{1,7}$/.test(q)) throw new ApiError("BAD_REQUEST", "bad epoch");
    const r = await docs.blobOf(
      parseDocId(c.req.param("docId") as string),
      q === undefined ? undefined : Number(q),
      which,
    );
    return new Response(r.stream, {
      status: 200,
      headers: {
        "content-type": "application/octet-stream",
        "content-length": String(r.size),
        "cache-control": r.immutable ? "public, max-age=31536000, immutable" : "no-store",
      },
    });
  };
  app.get("/v1/d/:docId/envelope", publicBytes("envelope"));
  app.get("/v1/d/:docId/roster", publicBytes("roster"));
  app.post("/v1/d/:docId/register", async (c) => {
    const r = await docs.register(
      parseDocId(c.req.param("docId")),
      bearer(c),
      parseRegister(await readJson(c)),
    );
    return c.json(r.body, r.status);
  });

  // ---- the fs adapter's signed URLs (only when that adapter is in use) ----
  app.all("/v1/_fs/*", async (c) => {
    if (!hasFsHandler(d.storage)) throw notFound();
    return d.storage.handleRequest(c.req.raw);
  });

  return app;
}
