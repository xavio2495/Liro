// The indexer's public, read-only API. Everything it serves is public chain data; the answer is a HINT: a client recomputes
// the log head from the events and compares it with the contract's own `logHeadOf` before relying on any of it.
import { randomBytes } from "node:crypto";
import { getConnInfo } from "@hono/node-server/conninfo";
import {
  ApiError,
  type Cidr,
  type Clock,
  Metrics,
  resolveClient,
  scrubUrls,
  systemClock,
  Windows,
} from "@liro/service-kit";
import type { Context } from "hono";
import { Hono } from "hono";
import type { IngestStatus } from "./ingest.js";
import type { KeyStatusStatus } from "./keystatus.js";
import { listSnapshots, readSnapshotFile } from "./snapshots.js";
import type { IndexerStore } from "./store.js";

const ZERO = "0".repeat(64);
const HEX32 = /^[0-9a-f]{64}$/;
const HEX20 = /^(?:0x)?[0-9a-fA-F]{40}$/;

export interface IndexerAppDeps {
  store: IndexerStore;
  status: () => IngestStatus;
  maxLagBlocks: number;
  trustedCidrs: Cidr[];
  perClientPerMinute: number;
  /** Where the snapshot files are; without it the snapshot routes answer an empty list and 404. */
  snapshotDir?: string;
  /** The key-status stream, when the indexer follows that contract; without it the key-status routes answer 404. */
  keyStatus?: { status: () => KeyStatusStatus };
  clock?: Clock;
  metrics?: Metrics;
  peerAddress?: (c: Context) => string | undefined;
  log?: (event: string, fields?: Record<string, string | number>) => void;
}

const hexParam = (v: string, what: string): string => {
  if (!HEX32.test(v))
    throw new ApiError("BAD_REQUEST", `${what} must be 64 lowercase hex characters`);
  return v;
};
const intParam = (
  v: string | undefined,
  def: number,
  min: number,
  max: number,
  what: string,
): number => {
  if (v === undefined) return def;
  if (!/^\d{1,12}$/.test(v)) throw new ApiError("BAD_REQUEST", `${what} must be a whole number`);
  const n = Number(v);
  if (n < min || n > max) throw new ApiError("BAD_REQUEST", `${what} must be ${min} to ${max}`);
  return n;
};

export function createIndexerApp(d: IndexerAppDeps): Hono {
  const app = new Hono();
  const clock = d.clock ?? systemClock;
  const metrics = d.metrics ?? new Metrics();
  const w = new Windows();
  let lastGc = clock.now();
  const peerOf =
    d.peerAddress ??
    ((c: Context) => {
      try {
        return getConnInfo(c).remote.address;
      } catch {
        return undefined;
      }
    });

  app.use("*", async (c, next) => {
    const reqId = randomBytes(8).toString("hex");
    // public data, GET only: any origin may read it
    if (c.req.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, OPTIONS",
          "access-control-max-age": "600",
          "x-liro-request-id": reqId,
        },
      });
    }
    if (c.req.method !== "GET") throw new ApiError("BAD_REQUEST", "this service only answers GET");
    const client = resolveClient(peerOf(c), c.req.header("x-forwarded-for"), d.trustedCidrs);
    const now = clock.now();
    // forget clients that have been quiet for a minute, so the table cannot grow with every address ever seen
    if (now - lastGc >= 60) {
      w.gc(now, 60);
      lastGc = now;
    }
    if (c.req.path !== "/health" && c.req.path !== "/readyz") {
      const wait = w.wait(`c:${client.key}`, 1, 60, d.perClientPerMinute, now);
      if (wait > 0) throw new ApiError("RATE_LIMITED", "too many requests, slow down", wait);
      w.add(`c:${client.key}`, 1, 60, now);
    }
    await next();
    metrics.inc("liro_indexer_http_requests_total", {
      route: c.req.routePath === "/*" ? "unmatched" : c.req.routePath,
      status: `${Math.floor(c.res.status / 100)}xx`,
    });
    const r = c.res;
    r.headers.set("x-liro-request-id", reqId);
    r.headers.set("x-content-type-options", "nosniff");
    r.headers.set("referrer-policy", "no-referrer");
    if (!r.headers.has("cache-control")) r.headers.set("cache-control", "no-store");
    r.headers.set("access-control-allow-origin", "*");
  });

  app.onError((err, c) => {
    if (err instanceof ApiError) {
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

  const headOf = (roomId: string) => {
    const r = d.store.room(roomId);
    const s = d.status();
    return {
      // false: this indexer has no event for the room (it may be new, or events were withheld): check the contract's logHeadOf
      known: r !== undefined,
      seq: r?.seq ?? 0,
      logHead: r?.head ?? ZERO,
      block: r ? d.store.lastBlock(roomId) : 0,
      indexedBlock: s.cursor,
      // the head folded here disagreed with the contract's: do not rely on this room's data
      ...(r?.suspect ? { suspect: true } : {}),
    };
  };

  // ready when it is following the chain without a standing error (no detail: that is /health)
  app.get("/readyz", (c) => {
    const s = d.status();
    const k = d.keyStatus?.status();
    const ok =
      s.lastError === null &&
      s.lagBlocks <= d.maxLagBlocks &&
      (k === undefined || k.lastError === null);
    return c.body(null, ok ? 204 : 503);
  });

  app.get("/health", (c) => {
    const s = d.status();
    const k = d.keyStatus?.status();
    const ok =
      s.lastError === null &&
      s.lagBlocks <= d.maxLagBlocks &&
      s.suspectRooms.length === 0 &&
      (k === undefined || (k.lastError === null && k.suspect.length === 0));
    return c.json(
      {
        ok,
        indexedBlock: s.cursor,
        lagBlocks: s.lagBlocks,
        // what the store holds, so an operator can tell "nothing happened yet" from "nothing was read"
        rooms: d.store.rooms().length,
        suspectRooms: s.suspectRooms.length,
        ...(k ? { keyStatus: { indexedBlock: k.cursor, suspectAccounts: k.suspect.length } } : {}),
        ...(s.lastError ? { error: scrubUrls(s.lastError).slice(0, 200) } : {}),
      },
      ok ? 200 : 503,
    );
  });

  app.get("/v1/rooms/:roomId/head", (c) =>
    c.json(headOf(hexParam(c.req.param("roomId"), "roomId"))),
  );

  app.get("/v1/rooms/:roomId/events", (c) => {
    const roomId = hexParam(c.req.param("roomId"), "roomId");
    const afterSeq = intParam(c.req.query("afterSeq"), 0, 0, 2 ** 48, "afterSeq");
    const limit = intParam(c.req.query("limit"), 500, 1, 1000, "limit");
    const events = d.store.events(roomId, afterSeq, limit).map((e) => ({
      seq: e.seq,
      block: e.block,
      logIndex: e.logIndex,
      txHash: e.txHash,
      topics: e.topics,
      data: e.data,
      head: e.head,
    }));
    return c.json({ events, head: headOf(roomId) });
  });

  const accountParam = (v: string): string => {
    if (!HEX20.test(v)) throw new ApiError("BAD_REQUEST", "account must be a 0x address");
    return v.toLowerCase().replace(/^0x/, "");
  };
  const needKeyStatus = () => {
    if (!d.keyStatus)
      throw new ApiError("NOT_FOUND", "this indexer does not follow the key-status contract");
    return d.keyStatus.status();
  };

  // The watermark is also readable from the contract (cardsNotBefore), which a client should prefer: this is a hint.
  app.get("/v1/keystatus/:account", (c) => {
    const k = needKeyStatus();
    const account = accountParam(c.req.param("account"));
    const w = d.store.ksWatermark(account);
    return c.json({
      account: `0x${account}`,
      cardsNotBefore: w.t,
      block: w.block,
      indexedBlock: k.cursor,
      ...(k.suspect.includes(account) ? { suspect: true } : {}),
    });
  });

  // Rotation records, oldest first. A record is an event with no contract state behind it: check the certificate itself.
  app.get("/v1/keystatus/:account/rotations", (c) => {
    const k = needKeyStatus();
    const account = accountParam(c.req.param("account"));
    const afterBlock = intParam(c.req.query("afterBlock"), 0, 0, 2 ** 48, "afterBlock");
    const afterIndex = intParam(c.req.query("afterIndex"), 0, 0, 2 ** 32, "afterIndex");
    const limit = intParam(c.req.query("limit"), 100, 1, 500, "limit");
    // with afterBlock only, start after that whole block
    const after =
      c.req.query("afterIndex") === undefined
        ? { block: afterBlock, logIndex: 2 ** 32 }
        : { block: afterBlock, logIndex: afterIndex };
    const rotations = d.store.ksEvents(account, "rotation", after, limit).map((e) => ({
      block: e.block,
      logIndex: e.logIndex,
      txHash: `0x${e.txHash}`,
      newKeyFingerprint: `0x${e.fingerprint}`,
      certHash: `0x${e.certHash}`,
    }));
    return c.json({ rotations, indexedBlock: k.cursor });
  });

  app.get("/v1/snapshots", (c) => c.json(d.snapshotDir ? listSnapshots(d.snapshotDir) : []));

  app.get("/v1/snapshots/:roomId/:file", (c) => {
    const f = d.snapshotDir
      ? readSnapshotFile(d.snapshotDir, c.req.param("roomId"), c.req.param("file"))
      : null;
    if (!f) throw new ApiError("NOT_FOUND", "no such snapshot file");
    return new Response(new Uint8Array(f.body), {
      headers: {
        "content-type": "application/json",
        // a full chunk never changes again; the head and the last partial chunk do
        "cache-control": f.immutable ? "public, max-age=31536000, immutable" : "no-store",
      },
    });
  });

  app.get("/v1/docs/:docId", (c) => {
    const room = d.store.roomOfDoc(hexParam(c.req.param("docId"), "docId"));
    if (!room) throw new ApiError("NOT_FOUND", "no event names that document");
    return c.json({ roomId: room });
  });

  return app;
}
