// The page's view of the blob gateway (SPEC-SERVICES §2). One interface, two implementations: `httpGateway` talks to a
// real gateway; `mockGateway` (mock.ts) keeps everything in memory so the Send and download flows can be built and
// tested before the service is deployed. Types come from the gateway's own types-only entry.

import type {
  CompleteRequest,
  CompleteResponse,
  ConfigResponse,
  InitUploadRequest,
  InitUploadResponse,
  MetaResponse,
  PartsResponse,
  PatchRequest,
  PowChallengeResponse,
  PresignedRequest,
  RegisterDocRequest,
  RegisterDocResponse,
  ResolveDocResponse,
  TokenRequest,
  TokenResponse,
  UploadStatusResponse,
} from "@liro/gateway/api";
import {
  MAX_ENVELOPE_BYTES,
  MAX_ERROR_BYTES,
  MAX_JSON_BYTES,
  MAX_ROSTER_BYTES,
  MAX_UNRANGED_BYTES,
  readCapped,
} from "./bounded.js";

export type {
  CompleteResponse,
  ConfigResponse,
  InitUploadResponse,
  MetaResponse,
  PresignedRequest,
  TokenResponse,
  UploadStatusResponse,
};

/** An error the page can show: the gateway's stable code plus its message, and how long to wait if it said so. */
export class GatewayError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
    readonly retryAfter?: number,
  ) {
    super(message);
    this.name = "GatewayError";
  }
}

export interface GatewayClient {
  config(): Promise<ConfigResponse>;
  initUpload(req: InitUploadRequest): Promise<InitUploadResponse>;
  uploadStatus(uploadId: string, cap: string): Promise<UploadStatusResponse>;
  partUrls(
    uploadId: string,
    cap: string,
    blobId: string,
    partNumbers: number[],
  ): Promise<PartsResponse>;
  completeUpload(uploadId: string, cap: string, req: CompleteRequest): Promise<CompleteResponse>;
  abortUpload(uploadId: string, cap: string): Promise<void>;
  mintToken(blobId: string, req: TokenRequest): Promise<TokenResponse>;
  /** A proof-of-work challenge sized for an upload of `totalBytes` (only needed when `config().powRequired`). */
  pow(totalBytes?: number): Promise<PowChallengeResponse>;
  /** docId → the registered epochs. `anchored` is a hint: the page checks the chain itself. */
  resolveDoc(docId: string): Promise<ResolveDocResponse>;
  registerDoc(
    docId: string,
    uploadCap: string,
    req: RegisterDocRequest,
  ): Promise<RegisterDocResponse>;
  /** The public envelope or roster bytes of an epoch (default: the current one). */
  docBytes(docId: string, which: "envelope" | "roster", epoch?: number): Promise<Uint8Array>;
  meta(blobId: string): Promise<MetaResponse>;
  patchBlob(blobId: string, deleteToken: string, req: PatchRequest): Promise<void>;
  deleteBlob(blobId: string, deleteToken: string): Promise<void>;
  /** PUT one presigned part or single blob; returns the ETag the storage answered with. */
  putPart(req: PresignedRequest, bytes: Uint8Array): Promise<string>;
  /** GET a presigned URL (optionally a byte range). */
  getBlob(req: PresignedRequest, range?: { start: number; end: number }): Promise<Uint8Array>;
}

/** The real client. `fetchImpl` carries the API calls (the web passes its network-policy fetch: timeouts, retries on idempotent reads); `storageFetch` carries the presigned part and blob requests. */
export function httpGateway(
  base: string,
  fetchImpl: typeof fetch = (input, init) => fetch(input, init),
  storageFetch: typeof fetch = (input, init) => fetch(input, init),
): GatewayClient {
  const root = base.replace(/\/+$/, "");
  const baseUrl = new URL(root);
  let knownOrigins: Set<string> | null = null;
  /** A presigned link comes from a service we do not fully trust: it must be https (or the gateway itself), stay on an announced origin, and carry only the headers a signature may need. */
  const checkPresigned = (req: PresignedRequest, method: "GET" | "PUT"): void => {
    const bad = (m: string): never => {
      throw new GatewayError("BAD_PRESIGNED_REQUEST", m, 502);
    };
    let u: URL;
    try {
      u = new URL(req.url);
    } catch {
      return bad("the upload link is not a URL");
    }
    if (req.method !== method) bad("the upload link has the wrong method");
    const sameAsGateway = u.origin === baseUrl.origin;
    if (u.protocol !== "https:" && !sameAsGateway) bad("the upload link is not https");
    if (u.username || u.password) bad("the upload link carries credentials");
    if (knownOrigins && !sameAsGateway && !knownOrigins.has(u.origin)) {
      bad("the upload link points outside the storage origins the gateway announced");
    }
    // x-amz-* for S3-style storage; for a Google bucket exactly its write-once condition and the date its lifecycle rule
    // reads, not x-goog-*, which also holds ACL and metadata headers
    for (const k of Object.keys(req.headers ?? {})) {
      if (
        !/^(content-type|content-length|if-none-match|x-amz-[a-z0-9-]+|x-goog-if-generation-match|x-goog-custom-time)$/i.test(
          k,
        )
      ) {
        bad(`the upload link asks for a header that is not allowed: ${k.slice(0, 40)}`);
      }
    }
  };
  // Writes are never retried by the policy fetch (only idempotent reads are), so a part PUT is retried here,
  // where the caller knows a repeat of the same part is safe.
  const call = async <T>(
    method: string,
    path: string,
    opts: {
      cap?: string;
      body?: unknown;
      empty?: boolean;
      binary?: boolean;
      maxBytes?: number;
    } = {},
  ): Promise<T> => {
    const headers: Record<string, string> = {};
    if (opts.cap) headers.authorization = `Bearer ${opts.cap}`;
    if (opts.body !== undefined) headers["content-type"] = "application/json";
    const res = await fetchImpl(`${root}${path}`, {
      method,
      headers,
      redirect: "error",
      ...(opts.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
    });
    if (!res.ok) {
      let code = "HTTP_ERROR";
      let message = `HTTP ${res.status}`;
      let retryAfter: number | undefined;
      try {
        const b = JSON.parse(
          new TextDecoder().decode(await readCapped(res, MAX_ERROR_BYTES, "an error answer")),
        ) as { error?: { code?: string; message?: string; retryAfter?: number } };
        if (b.error) {
          code = typeof b.error.code === "string" ? b.error.code.slice(0, 64) : code;
          message = typeof b.error.message === "string" ? b.error.message.slice(0, 300) : message;
          retryAfter = typeof b.error.retryAfter === "number" ? b.error.retryAfter : undefined;
        }
      } catch {
        /* a non-JSON, oversized or unreadable error body: keep the status text */
      }
      throw new GatewayError(code, message, res.status, retryAfter);
    }
    if (opts.binary)
      return (await readCapped(res, opts.maxBytes ?? MAX_ENVELOPE_BYTES, "the answer")) as T;
    if (opts.empty) return undefined as T;
    return JSON.parse(
      new TextDecoder().decode(await readCapped(res, MAX_JSON_BYTES, "the answer")),
    ) as T;
  };
  const enc = encodeURIComponent;
  return {
    config: async () => {
      const c = await call<ConfigResponse>("GET", "/v1/config");
      // From now on presigned links may only point at the origins the gateway itself announced.
      knownOrigins = new Set(c.storageOrigins ?? []);
      return c;
    },
    initUpload: (body) => call("POST", "/v1/uploads", { body }),
    uploadStatus: (id, cap) => call("GET", `/v1/uploads/${enc(id)}`, { cap }),
    partUrls: (id, cap, blobId, partNumbers) =>
      call("POST", `/v1/uploads/${enc(id)}/blobs/${enc(blobId)}/parts`, {
        cap,
        body: { partNumbers },
      }),
    completeUpload: (id, cap, body) =>
      call("POST", `/v1/uploads/${enc(id)}/complete`, { cap, body }),
    abortUpload: (id, cap) => call("DELETE", `/v1/uploads/${enc(id)}`, { cap, empty: true }),
    mintToken: (blobId, body) => call("POST", `/v1/blobs/${enc(blobId)}/token`, { body }),
    pow: (totalBytes) =>
      call("GET", totalBytes === undefined ? "/v1/pow" : `/v1/pow?size=${Math.floor(totalBytes)}`),
    resolveDoc: (docId) => call("GET", `/v1/d/${enc(docId)}`),
    registerDoc: (docId, cap, body) => call("POST", `/v1/d/${enc(docId)}/register`, { cap, body }),
    docBytes: (docId, which, epoch) =>
      call("GET", `/v1/d/${enc(docId)}/${which}${epoch === undefined ? "" : `?epoch=${epoch}`}`, {
        binary: true,
        maxBytes: which === "envelope" ? MAX_ENVELOPE_BYTES : MAX_ROSTER_BYTES,
      }),
    meta: (blobId) => call("GET", `/v1/blobs/${enc(blobId)}/meta`),
    patchBlob: (blobId, deleteToken, body) =>
      call("PATCH", `/v1/blobs/${enc(blobId)}`, { cap: deleteToken, body, empty: true }),
    deleteBlob: (blobId, deleteToken) =>
      call("DELETE", `/v1/blobs/${enc(blobId)}`, { cap: deleteToken, empty: true }),
    putPart: async (req, bytes) => {
      checkPresigned(req, "PUT");
      const res = await storageFetch(req.url, {
        method: "PUT",
        headers: req.headers,
        body: bytes as never,
        redirect: "error",
      });
      // a single-request PUT is write-once: 409 (local storage) or 412 (S3) on a repeat means it is already there
      if (res.status === 409 || res.status === 412) {
        throw new GatewayError("ALREADY_UPLOADED", "this part was already uploaded", res.status);
      }
      if (!res.ok)
        throw new GatewayError(
          "STORAGE_PUT_FAILED",
          `upload part failed: HTTP ${res.status}`,
          res.status,
        );
      const etag = res.headers.get("etag");
      if (!etag) {
        throw new GatewayError(
          "ETAG_NOT_EXPOSED",
          "the storage did not expose the part ETag (bucket CORS must expose ETag)",
          res.status,
        );
      }
      return etag.replace(/^"|"$/g, "");
    },
    getBlob: async (req, range) => {
      checkPresigned(req, "GET");
      const headers: Record<string, string> = { ...req.headers };
      if (range) headers.range = `bytes=${range.start}-${range.end}`;
      const res = await storageFetch(req.url, { method: "GET", headers, redirect: "error" });
      if (!res.ok && res.status !== 206) {
        await res.body?.cancel().catch(() => {});
        throw new GatewayError(
          "STORAGE_GET_FAILED",
          `download failed: HTTP ${res.status}`,
          res.status,
        );
      }
      if (!range) return readCapped(res, MAX_UNRANGED_BYTES, "the blob");
      const want = range.end - range.start + 1;
      if (res.status === 206) {
        // Content-Range must be the range asked for (or a part of it), never something else
        const m = /^bytes (\d+)-(\d+)\/(\d+|\*)$/.exec(res.headers.get("content-range") ?? "");
        if (!m || Number(m[1]) !== range.start || Number(m[2]) > range.end) {
          await res.body?.cancel().catch(() => {});
          throw new GatewayError(
            "BAD_RESPONSE",
            "the storage answered a different range than asked",
            502,
          );
        }
      } else if (Number(res.headers.get("content-length")) !== want) {
        // a plain 200 is acceptable only when it is exactly the bytes asked for (a range that covers the whole object)
        await res.body?.cancel().catch(() => {});
        throw new GatewayError(
          "BAD_RESPONSE",
          "the storage ignored the range and sent the whole blob",
          502,
        );
      }
      return readCapped(res, want, "the range");
    },
  };
}
