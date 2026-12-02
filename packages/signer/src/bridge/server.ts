import { randomBytes } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerOptions,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { type Network, SignerError } from "../config.js";
import type { KeyHandle } from "../keystore/handle.js";
import type { KeystoreSession } from "../keystore/session.js";
import { escapeControl, redact } from "../redact.js";
import { aadResponse, b64u, sealField, unb64u } from "./crypto.js";
import { ESCROW_NOT_AVAILABLE, type EscrowContext } from "./escrow-chain.js";
import { Pairings, type PairingUi } from "./pairing.js";
import type { ChainContext, KeyRoute, RouteCtx } from "./routes.js";
import { ANCHOR_ROUTES } from "./routes-anchor.js";
import { DEVICE_ROUTES } from "./routes-device.js";
import { OPEN_ROUTES } from "./routes-open.js";
import { PAY_ROUTES } from "./routes-pay.js";
import { REVOKE_ROUTES } from "./routes-revoke.js";
import { SEAL_ROUTES } from "./routes-seal.js";
import { VAULT_ROUTES } from "./routes-vault.js";
import { SealStore, SignedStore } from "./seal-store.js";
import { type BridgeSession, SessionTable } from "./session.js";
import type { Operation } from "./terminal.js";

/**
 * The localhost bridge's HTTP surface (SPEC-BRIDGE §3-§6). Every transport rule is enforced before routing and in the
 * order of the spec; anything that fails T1-T4 gets a bare refusal and is NOT counted against any session or pairing (so
 * a hostile website cannot lock the real user out). The bridge adds no new way to sign: handlers use the key handle the
 * CLI uses, and every key operation needs a terminal confirmation (later routes).
 */
export const MAX_BODY_BYTES = 8 * 1024 * 1024;
export const MAX_HEADER_BYTES = 16 * 1024;
export const MAX_HEADERS = 100;
export const BODY_TIMEOUT_MS = 10_000;
export const GLOBAL_RPS = 20;
const VERSION = "2.0";

export interface BridgeUi extends PairingUi {
  /** the confirmation of one key operation; false = refused or no answer */
  confirmOperation(op: Operation): Promise<boolean>;
  /** one line per request: method, path, origin, outcome. Never bodies, tokens or keys. */
  log(line: string): void;
}

export interface BridgeOptions {
  /** 0 picks a free port (tests); the default of the CLI is 41763 */
  port: number;
  /** exact origins; https only, or http://localhost:<p> / http://127.0.0.1:<p> when `dev` */
  origins: string[];
  dev?: boolean;
  /** exact origins of vaults that may be enrolled (SPEC-BRIDGE §6.9); none by default */
  vaultOrigins?: string[];
  network: string;
  profile: string;
  ui: BridgeUi;
  /** the unlocked key handle, or undefined while locked */
  handle: () => KeyHandle | undefined;
  /** the unlocked keystore session (counters, key operations), or undefined while locked */
  keystore?: () => KeystoreSession | undefined;
  /** the key-using endpoints this bridge serves (default: the device and open routes) */
  routes?: Record<string, KeyRoute>;
  /** the network profile (endpoints) the bridge sends and reads on */
  net?: Network;
  /** the chain context for verification, built on first use; absent = "not configured" */
  chain?: () => Promise<ChainContext>;
  /** the escrow behind paid access; absent = no escrow on this network ("payments are not available") */
  escrow?: () => Promise<EscrowContext>;
  now?: () => number;
  /** read timeout for headers and body (default 10 s); tests shorten it */
  bodyTimeoutMs?: number;
}

export interface RunningBridge {
  port: number;
  bridgeId: string;
  sessions: SessionTable;
  pairings: Pairings;
  /** seal states waiting for `seal/finish`; the owner wipes them on lock */
  seals: SealStore;
  /** manifests signed in this run, wiped on lock like the seals */
  signed: SignedStore;
  /** the last time an authenticated request or a completed pairing was seen (ms, the bridge clock) */
  lastActivityAt(): number;
  close(): Promise<void>;
}

const STATUS: Record<string, number> = {
  BAD_REQUEST: 400,
  UNKNOWN_FIELD: 400,
  BAD_PARAMS: 400,
  INVALID_ARGUMENT: 400,
  CARD_INVALID: 400,
  BAD_TOKEN: 401,
  TOKEN_ORIGIN: 401,
  TOKEN_EXPIRED: 401,
  PAIRING_FAILED: 401,
  NOT_YOUR_BRIDGE: 401,
  ORIGIN_NOT_ALLOWED: 403,
  CONFIRM_REFUSED: 403,
  CONFIRM_TIMEOUT: 403,
  LOCKED: 409,
  PAIRING_PENDING: 409,
  TOO_MANY_SESSIONS: 409,
  NETWORK_MISMATCH: 409,
  NOT_FOUND: 404,
  NOT_SIGNED_HERE: 409,
  WOULD_REVERT: 409,
  WINDOW_NOT_READY: 409,
  SEND_NOT_ALLOWED: 403,
  TX_WOULD_FAIL: 409,
  NOT_AN_UPLOADER: 409,
  WRONG_EPOCH: 409,
  NOT_CONFIGURED: 409,
  VERIFY_FAILED: 409,
  NOT_A_RECIPIENT: 409,
  CODEHASH_MISMATCH: 409,
  MANIFEST_NOT_ANCHORED: 409,
  PAYMENTS_NOT_AVAILABLE: 409,
  WRONG_CHAIN: 409,
  NO_CONTRACT: 409,
  NOT_AUTHORIZED: 403,
  UNKNOWN_ORDER: 404,
  UNKNOWN_OFFER: 404,
  ORDER_STATE: 409,
  OFFER_CLOSED: 409,
  TOKEN_NOT_ALLOWED: 409,
  NEEDS_APPROVAL: 409,
  INSUFFICIENT_FUNDS: 409,
  NOTHING_TO_WITHDRAW: 409,
  CREDIT_CHANGED: 409,
  REQUEST_MISMATCH: 409,
  METHOD_NOT_ALLOWED: 405,
  TOO_LARGE: 413,
  BAD_HOST: 421,
  RATE_LIMITED: 429,
  NETWORK_UNAVAILABLE: 502,
};

/** The page-visible error: the CLI's redaction and terminal escaping applied, internal failures reduced to an id. */
function errorBody(err: unknown): {
  status: number;
  body: { ok: false; error: { code: string; message: string } };
} {
  if (err instanceof SignerError && STATUS[err.code] !== undefined) {
    return {
      status: STATUS[err.code] as number,
      body: { ok: false, error: { code: err.code, message: escapeControl(redact(err.message)) } },
    };
  }
  const id = b64u(randomBytes(6));
  return {
    status: 500,
    body: {
      ok: false,
      error: { code: "INTERNAL_ERROR", message: `internal error (request ${id})` },
    },
  };
}

/** Strict request bodies: a JSON object, and no field the route does not name (T8). */
export function parseObject(
  bytes: Uint8Array,
  allowed: readonly string[],
): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes) || "{}");
  } catch {
    throw new SignerError("BAD_REQUEST", "the body is not JSON");
  }
  if (v === null || typeof v !== "object" || Array.isArray(v)) {
    throw new SignerError("BAD_REQUEST", "the body must be a JSON object");
  }
  for (const k of Object.keys(v)) {
    if (!allowed.includes(k))
      throw new SignerError("UNKNOWN_FIELD", `unknown field ${JSON.stringify(k).slice(0, 40)}`);
  }
  return v as Record<string, unknown>;
}

function checkOrigins(origins: string[], dev: boolean): void {
  if (origins.length === 0)
    throw new SignerError("INVALID_ARGUMENT", "at least one --origin is required");
  for (const o of origins) {
    let u: URL;
    try {
      u = new URL(o);
    } catch {
      throw new SignerError("INVALID_ARGUMENT", `origin ${JSON.stringify(o)} is not a URL`);
    }
    const exact = `${u.protocol}//${u.host}`;
    // a host is letters, digits, dots and hyphens (and a port): no wildcard can be written as an origin
    if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d{1,5})?$/.test(u.host)) {
      throw new SignerError(
        "INVALID_ARGUMENT",
        `origin ${o} must name one exact host: no wildcards`,
      );
    }
    const loopbackDev =
      dev && u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1");
    if (o !== exact || (u.protocol !== "https:" && !loopbackDev)) {
      throw new SignerError(
        "INVALID_ARGUMENT",
        `origin ${o} must be an exact https:// origin (http://localhost or 127.0.0.1 only with --dev), with no path, wildcard or trailing slash`,
      );
    }
  }
}

export async function startBridge(o: BridgeOptions): Promise<RunningBridge> {
  checkOrigins(o.origins, o.dev ?? false);
  if (o.vaultOrigins?.length) checkOrigins(o.vaultOrigins, o.dev ?? false);
  const now = o.now ?? Date.now;
  const origins = new Set(o.origins);
  const bridgeId = b64u(randomBytes(4));
  const sessions = new SessionTable(now);
  const seals = new SealStore(now);
  const signed = new SignedStore(now);
  let boundPort = 0;
  const pairings = new Pairings({
    bridgeId,
    network: o.network,
    address: () => {
      const h = o.handle();
      if (!h) throw new SignerError("LOCKED", "the bridge is locked");
      return h.address;
    },
    ui: o.ui,
    now,
  });
  const recent: number[] = [];
  const routes = o.routes ?? {
    ...DEVICE_ROUTES,
    ...VAULT_ROUTES,
    ...OPEN_ROUTES,
    ...SEAL_ROUTES,
    ...ANCHOR_ROUTES,
    ...REVOKE_ROUTES,
    ...PAY_ROUTES,
  };
  let activity = now();

  const server: Server = createServer(
    // the default checks request timeouts only every 30 s
    { maxHeaderSize: MAX_HEADER_BYTES, connectionsCheckingInterval: 250 } as ServerOptions,
    (req, res) => {
      void handle(req, res).catch((err) => {
        const e = errorBody(err);
        if (!res.headersSent) send(res, e.status, e.body, {});
        o.ui.log(`${req.method} ${req.url} -> 500 (internal)`);
      });
    },
  );
  server.maxHeadersCount = MAX_HEADERS + 1; // one more than allowed, so "too many" is detectable instead of silently trimmed
  server.headersTimeout = o.bodyTimeoutMs ?? BODY_TIMEOUT_MS;
  server.requestTimeout = o.bodyTimeoutMs ?? BODY_TIMEOUT_MS;
  server.keepAliveTimeout = 5_000;

  function send(
    res: ServerResponse,
    status: number,
    body: unknown,
    headers: Record<string, string>,
  ): Uint8Array {
    const bytes = new TextEncoder().encode(JSON.stringify(body));
    res.writeHead(status, {
      "content-type": "application/json",
      "content-length": String(bytes.length),
      "cache-control": "no-store",
      ...headers,
    });
    res.end(bytes);
    return bytes;
  }

  const bare = (res: ServerResponse, status: number): void => {
    res.writeHead(status, { "cache-control": "no-store", "content-length": "0" });
    res.end();
  };

  async function readBody(req: IncomingMessage): Promise<Uint8Array> {
    const declared = req.headers["content-length"];
    if (declared !== undefined && Number(declared) > MAX_BODY_BYTES) {
      throw new SignerError("TOO_LARGE", "the request body is above 8 MiB");
    }
    const chunks: Buffer[] = [];
    let total = 0;
    // an explicit deadline for the whole body: a client that trickles one byte at a time cannot hold the connection
    const timer = setTimeout(() => req.destroy(), o.bodyTimeoutMs ?? BODY_TIMEOUT_MS);
    try {
      for await (const c of req) {
        total += (c as Buffer).length;
        if (total > MAX_BODY_BYTES)
          throw new SignerError("TOO_LARGE", "the request body is above 8 MiB");
        chunks.push(c as Buffer);
      }
    } finally {
      clearTimeout(timer);
    }
    return new Uint8Array(Buffer.concat(chunks));
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = req.method ?? "";
    const url = req.url ?? "";
    const path = url.split("?")[0] ?? "";
    // T2: only the literal loopback host and the bound port: DNS rebinding and `localhost` are refused, bare
    if (req.headers.host !== `127.0.0.1:${boundPort}`) return bare(res, 421);
    if (req.rawHeaders.length / 2 > MAX_HEADERS) return bare(res, 431);
    // T4: the origin must be one of ours, exactly; no Origin at all is a non-browser caller. Bare refusal, nothing echoed.
    const origin = req.headers.origin;
    if (typeof origin !== "string" || !origins.has(origin)) return bare(res, 403);
    const t = now();
    while (recent.length > 0 && t - (recent[0] as number) > 1000) recent.shift();
    if (recent.length >= GLOBAL_RPS) return bare(res, 429);
    recent.push(t);

    const cors = {
      "access-control-allow-origin": origin,
      vary: "Origin",
      "access-control-expose-headers": "X-Liro-Rmac",
    };
    // T5: the preflight, including Chrome's Local Network Access question
    if (method === "OPTIONS") {
      res.writeHead(204, {
        ...cors,
        "access-control-allow-methods": "GET, POST",
        "access-control-allow-headers":
          "Content-Type, X-Liro-Bridge, X-Liro-Session, X-Liro-Seq, X-Liro-Mac",
        "access-control-max-age": "60",
        "access-control-allow-private-network": "true",
        "cache-control": "no-store",
      });
      return void res.end();
    }
    let authed: { session: BridgeSession; reqMac: Uint8Array } | undefined;
    const fail = (err: unknown, line: string): void => {
      const e = errorBody(err);
      const extra: Record<string, string> = { ...cors };
      // an error after authentication is MAC'd too: the page rejects any answer without a valid Rmac
      if (authed && sessions.list().includes(authed.session)) {
        const bytes = new TextEncoder().encode(JSON.stringify(e.body));
        extra["x-liro-rmac"] = b64u(
          sessions.respondMac(authed.session, authed.reqMac, e.status, bytes),
        );
      }
      send(res, e.status, e.body, extra);
      o.ui.log(`${method} ${path} ${origin} -> ${e.status} ${e.body.error.code}${line}`);
    };
    // T3: the custom header forces a CORS preflight and a simple form POST cannot carry it
    if (req.headers["x-liro-bridge"] !== "2")
      return fail(new SignerError("BAD_REQUEST", "missing X-Liro-Bridge: 2"), "");
    if (method !== "GET" && method !== "POST")
      return fail(new SignerError("METHOD_NOT_ALLOWED", "GET or POST only"), "");
    if (
      method === "POST" &&
      !/^application\/json(;\s*charset=utf-8)?$/i.test(req.headers["content-type"] ?? "")
    ) {
      return fail(new SignerError("BAD_REQUEST", "Content-Type must be application/json"), "");
    }
    if (url.includes("?") || url.includes("#"))
      return fail(new SignerError("BAD_REQUEST", "no query strings"), "");

    let bodyBytes: Uint8Array;
    try {
      bodyBytes = await readBody(req);
    } catch (err) {
      return fail(err, "");
    }

    const answer = (
      status: number,
      body: unknown,
      macOf?: (bytes: Uint8Array) => Uint8Array,
    ): void => {
      const bytes = new TextEncoder().encode(JSON.stringify(body));
      const extra: Record<string, string> = { ...cors };
      if (macOf) extra["x-liro-rmac"] = b64u(macOf(bytes));
      send(res, status, body, extra);
      o.ui.log(`${method} ${path} ${origin} -> ${status}`);
    };
    const ok = (result: unknown) => ({ ok: true, network: o.network, result });

    try {
      if (method === "GET" && path === "/v2/status") {
        // no account information while unpaired
        return answer(
          200,
          ok({
            version: VERSION,
            network: o.network,
            profile: o.profile,
            locked: !o.handle(),
            paired: sessions.size > 0,
            bridgeId,
          }),
        );
      }
      if (method === "POST" && path === "/v2/pair/start") {
        if (!o.handle())
          throw new SignerError("LOCKED", "the bridge is locked: unlock it in the terminal first");
        const b = parseObject(bodyBytes, ["Np", "mode"]);
        if (b.mode !== undefined && b.mode !== "link" && b.mode !== "words")
          throw new SignerError("BAD_REQUEST", "mode is link or words");
        const r = await pairings.start(
          origin,
          unb64u(b.Np, 32),
          b.mode === "link" ? "link" : "words",
        );
        return answer(
          200,
          ok({ pairingId: r.pairingId, Nb: b64u(r.nb), pk: b64u(r.pk), bridgeId: r.bridgeId }),
        );
      }
      if (method === "POST" && path === "/v2/pair/finish") {
        if (!o.handle()) throw new SignerError("LOCKED", "the bridge is locked");
        if (!sessions.canAdd())
          throw new SignerError(
            "TOO_MANY_SESSIONS",
            "four sessions are open: end one in the terminal first",
          );
        const b = parseObject(bodyBytes, ["pairingId", "ct", "proofP"]);
        if (typeof b.pairingId !== "string" || b.pairingId.length > 64)
          throw new SignerError("BAD_REQUEST", "pairingId");
        const f = await pairings.finish(origin, {
          pairingId: b.pairingId,
          ct: unb64u(b.ct, 1568),
          proofP: unb64u(b.proofP, 32),
        });
        sessions.add(f.reply.sessionId, f.sessionKey, origin, Number(f.reply.expiresAt) * 1000);
        activity = now();
        return answer(
          200,
          ok({
            sessionId: f.reply.sessionId,
            expiresAt: f.reply.expiresAt.toString(),
            network: f.reply.network,
            address: f.reply.address,
            bridgeId: f.reply.bridgeId,
            proofB: b64u(f.proofB),
          }),
        );
      }

      // everything else needs a session: the MAC is the credential
      const hdr = (n: string): string | undefined => {
        const v = req.headers[n];
        return typeof v === "string" ? v : undefined;
      };
      let macBytes: Uint8Array | undefined;
      try {
        const m = hdr("x-liro-mac");
        macBytes = m === undefined ? undefined : unb64u(m, 32);
      } catch {
        macBytes = undefined;
      }
      const auth = sessions.authenticate(hdr("x-liro-session"), hdr("x-liro-seq"), macBytes, {
        method,
        path,
        body: bodyBytes,
        origin,
      });
      const { session, reqMac } = auth;
      authed = auth;
      const mac = (status: number) => (bytes: Uint8Array) =>
        sessions.respondMac(session, reqMac, status, bytes);
      const handleNow = o.handle();
      if (!handleNow) throw new SignerError("LOCKED", "the bridge is locked");
      if (method === "POST" && path === "/v2/session/end") {
        parseObject(bodyBytes, []);
        const body = ok({ ended: true });
        const bytes = new TextEncoder().encode(JSON.stringify(body));
        const rmac = b64u(sessions.respondMac(session, reqMac, 200, bytes)); // computed BEFORE the key is wiped
        seals.wipeSession(session.id);
        signed.wipeSession(session.id);
        sessions.end(session.id);
        send(res, 200, body, { ...cors, "x-liro-rmac": rmac });
        o.ui.log(`${method} ${path} ${origin} -> 200`);
        return;
      }
      if (method === "POST" && path === "/v2/identity") {
        parseObject(bodyBytes, []);
        const gens = handleNow.generations();
        return answer(
          200,
          ok({
            address: handleNow.address,
            evmAddress: handleNow.evmAddress,
            mldsaKeyFingerprint: handleNow.mldsaFingerprint(),
            kemKeyId: gens.seal.find((g) => g.status === "active")?.kemKeyId ?? null,
          }),
          mac(200),
        );
      }
      const route = method === "POST" ? routes[path] : undefined;
      if (route) {
        const body = parseObject(bodyBytes, route.fields);
        const ks = o.keystore?.();
        if (!ks || ks.isLocked()) throw new SignerError("LOCKED", "the bridge is locked");
        const ctx: RouteCtx = {
          path,
          origin,
          now: () => new Date(now()),
          ks,
          id: ks.handle.identity(),
          ui: o.ui,
          vaultOrigins: o.vaultOrigins ?? [],
          sessionId: session.id,
          sessionAlive: (id) => sessions.list().some((s) => s.id === id),
          seals,
          signed,
          net: () => {
            if (!o.net)
              throw new SignerError(
                "NOT_CONFIGURED",
                "this bridge was started without a network profile",
              );
            return o.net;
          },
          chain: async () => {
            if (!o.chain) {
              throw new SignerError(
                "NOT_CONFIGURED",
                "this bridge has no V2 contract configured (set LIRO_ROOMS_ADDRESS)",
              );
            }
            return o.chain();
          },
          escrow: async () => {
            if (!o.escrow) throw new SignerError("PAYMENTS_NOT_AVAILABLE", ESCROW_NOT_AVAILABLE);
            const e = await o.escrow();
            await e.verifyIdentity(); // the chain and the code are checked before a route reads anything from it
            return e;
          },
          sealResult: (plaintext) =>
            sealField(session.key, "s2c", auth.seq, aadResponse(path, auth.seq, reqMac), plaintext),
          confirm: async (op) => {
            const yes = await o.ui.confirmOperation({ ...op, origin });
            if (!yes)
              throw new SignerError(
                "CONFIRM_REFUSED",
                "the operation was not confirmed in the terminal",
              );
            // the bridge may have locked, or the session ended, while the user was thinking: nothing is signed then
            if (!sessions.list().includes(session) || ks.isLocked() || o.keystore?.() !== ks) {
              throw new SignerError(
                "LOCKED",
                "the bridge was locked or the session ended while the operation was waiting",
              );
            }
            activity = now(); // only a CONFIRMED key operation counts as use for the idle lock
          },
        };
        const result = await sessions.runOp(session, () => route.run(ctx, body));
        return answer(200, ok(result), mac(200));
      }
      throw new SignerError("NOT_FOUND", "no such endpoint");
    } catch (err) {
      return fail(err, "");
    }
  }

  await new Promise<void>((resolve, reject) => {
    server.once("error", (err: NodeJS.ErrnoException) => {
      reject(
        err.code === "EADDRINUSE"
          ? new SignerError(
              "PORT_TAKEN",
              `another process holds port ${o.port}; do not pair. There is no fallback port.`,
            )
          : err,
      );
    });
    // T1: loopback only, never 0.0.0.0 or ::
    server.listen({ port: o.port, host: "127.0.0.1", exclusive: true }, () => {
      boundPort = (server.address() as AddressInfo).port;
      resolve();
    });
  });

  return {
    port: boundPort,
    bridgeId,
    sessions,
    pairings,
    seals,
    signed,
    lastActivityAt: () => activity,
    close: () =>
      new Promise<void>((resolve) => {
        seals.wipeAll();
        signed.wipeAll();
        sessions.endAll();
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
