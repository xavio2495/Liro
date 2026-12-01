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
  // Writes are never retried by the policy fetch (only idempotent reads are), so a part PUT is retried here,
  // where the caller knows a repeat of the same part is safe.
  const call = async <T>(
    method: string,
    path: string,
    opts: { cap?: string; body?: unknown; empty?: boolean; binary?: boolean } = {},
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
        const b = (await res.json()) as {
          error?: { code?: string; message?: string; retryAfter?: number };
        };
        if (b.error) {
          code = b.error.code ?? code;
          message = b.error.message ?? message;
          retryAfter = b.error.retryAfter;
        }
      } catch {
        /* a non-JSON error body: keep the status text */
      }
      throw new GatewayError(code, message, res.status, retryAfter);
    }
    if (opts.binary) return new Uint8Array(await res.arrayBuffer()) as T;
    return (opts.empty ? undefined : await res.json()) as T;
  };
  const enc = encodeURIComponent;
  return {
    config: () => call("GET", "/v1/config"),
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
      }),
    meta: (blobId) => call("GET", `/v1/blobs/${enc(blobId)}/meta`),
    patchBlob: (blobId, deleteToken, body) =>
      call("PATCH", `/v1/blobs/${enc(blobId)}`, { cap: deleteToken, body, empty: true }),
    deleteBlob: (blobId, deleteToken) =>
      call("DELETE", `/v1/blobs/${enc(blobId)}`, { cap: deleteToken, empty: true }),
    putPart: async (req, bytes) => {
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
      const headers: Record<string, string> = { ...req.headers };
      if (range) headers.range = `bytes=${range.start}-${range.end}`;
      const res = await storageFetch(req.url, { method: "GET", headers, redirect: "error" });
      if (!res.ok && res.status !== 206) {
        throw new GatewayError(
          "STORAGE_GET_FAILED",
          `download failed: HTTP ${res.status}`,
          res.status,
        );
      }
      return new Uint8Array(await res.arrayBuffer());
    },
  };
}
