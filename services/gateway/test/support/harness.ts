import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ManualClock } from "@liro/service-kit";
import type { Hono } from "hono";
import type { PresignedRequest } from "../../src/api.js";
import { parseConfig } from "../../src/config.js";
import { createGateway, type GatewayOverrides } from "../../src/gateway.js";
import { SqliteStore } from "../../src/store.js";
import { FakeS3 } from "./fake-s3.js";
import { lazyPgStore } from "./pg.js";

export const T0 = 1_800_000_000;
export const APP_ORIGIN = "http://app.test";
export const PART = 64 * 1024; // fs/dev part size for tests

export const sha256 = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");
export const token = (): { token: string; h: string } => {
  const b = randomBytes(32);
  return { token: b.toString("base64url"), h: sha256(b) };
};
export const bytes = (n: number, seed = 1): Uint8Array => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + seed) & 255;
  return out;
};

export interface Harness {
  app: Hono;
  gw: ReturnType<typeof createGateway>;
  clock: ManualClock;
  dir: string;
  s3?: FakeS3;
  call(
    method: string,
    path: string,
    o?: { body?: unknown; bearer?: string; headers?: Record<string, string> },
  ): Promise<{ status: number; json: any; headers: Headers }>;
  send(req: PresignedRequest, body?: Uint8Array, extra?: Record<string, string>): Promise<Response>;
  cleanup(): void;
}

export function makeHarness(
  o: {
    env?: Record<string, string>;
    overrides?: GatewayOverrides;
    s3?: boolean;
    minPartSize?: number;
  } = {},
): Harness {
  const dir = mkdtempSync(join(tmpdir(), "liro-gw-"));
  const clock = new ManualClock(T0);
  const env: Record<string, string> = {
    LIRO_PROFILE: "dev",
    DATA_DIR: dir,
    PUBLIC_BASE_URL: "http://gw.test",
    ALLOWED_ORIGINS: APP_ORIGIN,
    MAX_BLOB_BYTES: String(64 * 1024 * 1024),
    // generous by default: tests that exercise a limit set their own
    RELAY_WEBHOOK_URL: "http://relay.test/v1/internal/events",
    RELAY_WEBHOOK_SECRET: "s".repeat(40),
    ANON_UPLOADS_PER_HOUR: "100000",
    ANON_OPEN_UPLOADS: "1000",
    ANON_BYTES_PER_DAY: String(1024 ** 4),
    ANON_PENDING_BYTES: String(1024 ** 4),
    GLOBAL_UPLOADS_PER_MINUTE: "1000000",
    PUBLIC_REQUESTS_PER_MINUTE: "1000000",
    ...(o.s3
      ? {
          STORAGE: "s3",
          S3_ENDPOINT: "http://s3.test",
          S3_REGION: "eu-test-1",
          S3_BUCKET: "liro",
          S3_ACCESS_KEY_ID: "AKIATEST",
          S3_SECRET_ACCESS_KEY: "secret",
          PART_SIZE: String(5 * 1024 * 1024),
        }
      : { STORAGE: "fs", PART_SIZE: String(PART) }),
    ...o.env,
  };
  const config = parseConfig(env);
  const s3 = o.s3
    ? new FakeS3({
        bucket: "liro",
        region: "eu-test-1",
        accessKeyId: "AKIATEST",
        secretAccessKey: "secret",
        clock,
        minPartSize: o.minPartSize,
      })
    : undefined;
  const gw = createGateway(config, {
    peerAddress: (c) => c.req.header("x-test-peer") ?? "198.51.100.1",
    clock,
    store: process.env.LIRO_TEST_STORE === "pg" ? lazyPgStore() : new SqliteStore(":memory:"),
    ...(s3 ? { fetch: s3.fetch as typeof fetch } : {}),
    ...o.overrides,
  });
  const app = gw.app;

  return {
    app,
    gw,
    clock,
    dir,
    s3,
    async call(method, path, c = {}) {
      const headers: Record<string, string> = { ...c.headers };
      if (c.bearer) headers.authorization = `Bearer ${c.bearer}`;
      if (c.body !== undefined) headers["content-type"] = "application/json";
      const res = await app.fetch(
        new Request(`http://gw.test${path}`, {
          method,
          headers,
          body: c.body === undefined ? undefined : JSON.stringify(c.body),
        }),
      );
      const text = await res.text();
      return { status: res.status, json: text ? safeJson(text) : null, headers: res.headers };
    },
    async send(req, body, extra = {}) {
      const headers = new Headers({ ...req.headers, ...extra });
      if (body && !headers.has("content-length"))
        headers.set("content-length", String(body.length));
      const r = new Request(req.url, {
        method: req.method,
        headers,
        body: body as never,
      });
      return s3 ? s3.fetch(r) : app.fetch(r);
    },
    cleanup() {
      gw.store.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

function safeJson(t: string): unknown {
  try {
    return JSON.parse(t);
  } catch {
    return t;
  }
}

export interface Uploaded {
  uploadId: string;
  cap: string;
  blobId: string;
  fetch: { token: string; h: string };
  del: { token: string; h: string };
  data: Uint8Array;
}

/** init → PUT every part → complete, for one blob. */
export async function uploadOne(
  h: Harness,
  data: Uint8Array,
  opts: {
    ttlDays?: number;
    downloadLimit?: number | null;
    role?: string;
    sha256?: boolean | string;
    kind?: "member" | "link" | "request";
  } = {},
): Promise<Uploaded> {
  const fetchTok = token();
  const del = token();
  const init = await h.call("POST", "/v1/uploads", {
    body: {
      blobs: [
        {
          role: opts.role ?? "body",
          size: data.length,
          ...(opts.sha256 === false
            ? {}
            : { sha256: typeof opts.sha256 === "string" ? opts.sha256 : sha256(data) }),
          ...(opts.ttlDays ? { ttlDays: opts.ttlDays } : {}),
          ...(opts.downloadLimit !== undefined ? { downloadLimit: opts.downloadLimit } : {}),
          fetchVerifiers: [{ kind: opts.kind ?? "link", id: "k", h: fetchTok.h }],
          deleteVerifier: del.h,
        },
      ],
    },
  });
  if (init.status !== 201)
    throw new Error(`init failed ${init.status} ${JSON.stringify(init.json)}`);
  const b = init.json.blobs[0];
  const cap = init.json.uploadCap as string;
  const uploadId = init.json.uploadId as string;
  if (b.mode === "single") {
    const r = await h.send(b.partUrls[0], data);
    if (r.status !== 200) throw new Error(`put failed ${r.status}`);
  } else {
    let urls = b.partUrls as PresignedRequest[];
    for (let n = 1; n <= b.partCount; n++) {
      if (n > urls.length)
        urls = (
          await h.call("POST", `/v1/uploads/${uploadId}/blobs/${b.blobId}/parts`, {
            bearer: cap,
            body: { partNumbers: [n] },
          })
        ).json.partUrls.map((x: PresignedRequest) => x);
      const url = n <= b.partCount && urls[n - 1] ? urls[n - 1] : urls[0];
      const start = (n - 1) * b.partSize;
      const r = await h.send(
        url as PresignedRequest,
        data.slice(start, Math.min(start + b.partSize, data.length)),
      );
      if (r.status !== 200) throw new Error(`part ${n} failed ${r.status}`);
    }
  }
  const done = await h.call("POST", `/v1/uploads/${uploadId}/complete`, {
    bearer: cap,
    body: { blobs: [{ blobId: b.blobId }] },
  });
  if (done.status !== 200 && done.status !== 202)
    throw new Error(`complete failed ${done.status} ${JSON.stringify(done.json)}`);
  return { uploadId, cap, blobId: b.blobId, fetch: fetchTok, del, data };
}

export async function download(
  h: Harness,
  u: Uploaded,
  session?: string,
  kind: "member" | "link" | "request" = "link",
) {
  return h.call("POST", `/v1/blobs/${u.blobId}/token`, {
    body: { kind, token: u.fetch.token, ...(session ? { session } : {}) },
  });
}
