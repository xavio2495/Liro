// S3-compatible BlobStorage (AWS S3, Cloudflare R2, MinIO). Presigning is SigV4 through aws4fetch; the gateway's own
// calls (multipart control, head, read, delete, tagging) are signed requests sent through an injectable fetch, so the
// unit tests run against an in-memory fake with no network.

import type { Clock } from "@liro/service-kit";
import { ApiError } from "@liro/service-kit";
import { AwsClient } from "aws4fetch";
import type { BlobClass, BlobStorage, ByteRange, PartInfo, PresignedRequest } from "./types.js";
import { BLOB_KEY_RE, normEtag } from "./types.js";

export interface S3StorageOptions {
  endpoint: string;
  region: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  pathStyle: boolean;
  clock: Clock;
  fetch?: typeof fetch | undefined;
  /** `gcs`: Google Cloud Storage through its S3 interoperability (see the notes on GCS below). Default `aws`. */
  flavor?: "aws" | "gcs" | undefined;
  /** gcs only: an OAuth token for the JSON API, used to move an object's custom time. Default: the metadata server's. */
  gcsToken?: (() => Promise<string>) | undefined;
}

// GCS differences. The XML API has no object tags, so the lifecycle backstop cannot be tag-based. The class is carried in the
// object's custom time instead: one bucket rule deletes at `daysSinceCustomTime >= LIFE_DAYS.room`, a `room` object is stamped
// with the time of the upload and a `drop` object with a time (LIFE_DAYS.room - LIFE_DAYS.drop) days earlier, so it reaches the
// threshold after LIFE_DAYS.drop days. Custom time can only move forward, which is exactly what a promotion from drop to room
// does. Write-once is `x-goog-if-generation-match: 0` (GCS does not honour If-None-Match on writes).
export const LIFE_DAYS = { drop: 32, room: 367 } as const;
const DAY_S = 86_400;
const rfc3339 = (unixSeconds: number): string =>
  new Date(unixSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
export function customTimeFor(c: BlobClass, now: number): string {
  return rfc3339(c === "room" ? now : now - (LIFE_DAYS.room - LIFE_DAYS.drop) * DAY_S);
}

async function metadataToken(doFetch: typeof fetch): Promise<string> {
  const res = await doFetch(
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
    { headers: { "metadata-flavor": "Google" }, signal: AbortSignal.timeout(5000) },
  );
  if (!res.ok) throw new ApiError("UNAVAILABLE", "storage credentials are unavailable");
  const j = (await res.json()) as { access_token?: unknown };
  if (typeof j.access_token !== "string")
    throw new ApiError("UNAVAILABLE", "storage credentials are unavailable");
  return j.access_token;
}

const tagFor = (c: BlobClass): string => `liro-class=${c}`;
const xml = (s: string): string =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const unxml = (s: string): string =>
  s
    .replace(/&quot;/g, '"')
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");

function amzDate(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString().replace(/[:-]|\.\d{3}/g, "");
}

export class S3Storage implements BlobStorage {
  readonly kind = "s3" as const;
  private readonly client: AwsClient;
  private readonly o: S3StorageOptions;
  private readonly doFetch: typeof fetch;

  constructor(o: S3StorageOptions) {
    this.o = o;
    this.doFetch = o.fetch ?? fetch;
    this.client = new AwsClient({
      accessKeyId: o.accessKeyId,
      secretAccessKey: o.secretAccessKey,
      region: o.region,
      service: "s3",
    });
  }

  // ---- URLs and signing ---------------------------------------------------------------------------------------------

  private objectUrl(key: string, query?: Record<string, string>): URL {
    if (!BLOB_KEY_RE.test(key)) throw new ApiError("BAD_REQUEST", "bad storage key");
    const e = new URL(this.o.endpoint);
    const path = key.split("/").map(encodeURIComponent).join("/");
    const u = this.o.pathStyle
      ? new URL(`${e.origin}/${encodeURIComponent(this.o.bucket)}/${path}`)
      : new URL(`${e.protocol}//${this.o.bucket}.${e.host}/${path}`);
    for (const [k, v] of Object.entries(query ?? {})) u.searchParams.set(k, v);
    return u;
  }

  /** A SigV4 query-string presigned request. `signHeaders` are signed and must be sent by the client unchanged. */
  private async presign(
    method: "GET" | "PUT",
    url: URL,
    ttlSeconds: number,
    signHeaders: Record<string, string>,
  ): Promise<PresignedRequest> {
    const now = this.o.clock.now();
    url.searchParams.set("X-Amz-Expires", String(ttlSeconds));
    const signed = await this.client.sign(new Request(url, { method, headers: signHeaders }), {
      aws: { signQuery: true, allHeaders: true, datetime: amzDate(now) },
    });
    const { "content-length": _cl, ...headers } = signHeaders;
    return { method, url: signed.url, headers, expiresAt: now + ttlSeconds };
  }

  /** A server-side signed call. Errors never leak the provider's body. */
  private async call(
    method: string,
    url: URL,
    init: { headers?: Record<string, string>; body?: string } = {},
  ): Promise<Response> {
    const signed = await this.client.sign(
      new Request(url, { method, headers: init.headers, body: init.body }),
      {
        aws: { datetime: amzDate(this.o.clock.now()) },
      },
    );
    try {
      return await this.doFetch(signed);
    } catch {
      throw new ApiError("UNAVAILABLE", "storage is unavailable");
    }
  }

  /**
   * The client is told only the status. The provider's own error code and message are kept on the error as `detail`, for
   * the operator (the doctor prints it): never the URL, the signature or the access key, which other tags of the body carry.
   */
  private async failure(res: Response, text?: string): Promise<{ detail: string }> {
    const body = text ?? (await res.text().catch(() => ""));
    const tag = (name: string) =>
      new RegExp(`<${name}>([^<]{0,300})</${name}>`).exec(body)?.[1] ?? "";
    const detail = [tag("Code"), tag("Message"), tag("Details")]
      .filter(Boolean)
      .join(": ")
      .split(this.o.accessKeyId)
      .join("[key]")
      .replace(/https?:\/\/\S+/g, "[url]")
      .replace(/\s+/g, " ")
      .slice(0, 300);
    return { detail: `${res.status}${detail ? ` ${unxml(detail)}` : ""}` };
  }

  private async fail(res: Response, what: string): Promise<never> {
    const e = new ApiError("UNAVAILABLE", `storage error ${res.status}`);
    throw Object.assign(e, { detail: `${what}: ${(await this.failure(res)).detail}` });
  }

  /**
   * A server-side call signed in the QUERY, so the request carries no `x-amz-*` header. GCS refuses a request that mixes
   * `x-amz-*` and `x-goog-*` headers, and a header-signed request always has `x-amz-*` ones.
   */
  private async callQuerySigned(
    method: string,
    url: URL,
    headers: Record<string, string>,
  ): Promise<Response> {
    url.searchParams.set("X-Amz-Expires", "60");
    const signed = await this.client.sign(new Request(url, { method, headers }), {
      aws: { signQuery: true, allHeaders: true, datetime: amzDate(this.o.clock.now()) },
    });
    try {
      return await this.doFetch(signed);
    } catch {
      throw new ApiError("UNAVAILABLE", "storage is unavailable");
    }
  }

  // ---- presigned requests ---------------------------------------------------------------------------------------------

  presignPut(
    key: string,
    o: { size: number; ttlSeconds: number; blobClass: BlobClass },
  ): Promise<PresignedRequest> {
    // Write-once (If-None-Match) and sized (content-length is signed), tagged for the lifecycle backstop.
    if (this.o.flavor === "gcs") {
      return this.presign("PUT", this.objectUrl(key), o.ttlSeconds, {
        "content-length": String(o.size),
        "x-goog-if-generation-match": "0",
        "x-goog-custom-time": customTimeFor(o.blobClass, this.o.clock.now()),
      });
    }
    return this.presign("PUT", this.objectUrl(key), o.ttlSeconds, {
      "content-length": String(o.size),
      "if-none-match": "*",
      "x-amz-tagging": tagFor(o.blobClass),
    });
  }

  presignPart(
    key: string,
    providerUploadId: string,
    partNumber: number,
    o: { size: number; ttlSeconds: number },
  ): Promise<PresignedRequest> {
    return this.presign(
      "PUT",
      this.objectUrl(key, { partNumber: String(partNumber), uploadId: providerUploadId }),
      o.ttlSeconds,
      {
        "content-length": String(o.size),
      },
    );
  }

  presignGet(key: string, o: { ttlSeconds: number }): Promise<PresignedRequest> {
    return this.presign(
      "GET",
      this.objectUrl(key, {
        "response-content-type": "application/octet-stream",
        "response-cache-control": "no-store",
      }),
      o.ttlSeconds,
      {},
    );
  }

  // ---- multipart ------------------------------------------------------------------------------------------------------

  async createMultipart(
    key: string,
    o: { size: number; blobClass: BlobClass },
  ): Promise<{ providerUploadId: string }> {
    const url = this.objectUrl(key, { uploads: "" });
    const res =
      this.o.flavor === "gcs"
        ? await this.callQuerySigned("POST", url, {
            "x-goog-custom-time": customTimeFor(o.blobClass, this.o.clock.now()),
            "content-type": "application/octet-stream",
          })
        : await this.call("POST", url, {
            headers: {
              "x-amz-tagging": tagFor(o.blobClass),
              "content-type": "application/octet-stream",
            },
          });
    if (!res.ok) await this.fail(res, "start of a multipart upload");
    const m = /<UploadId>([^<]+)<\/UploadId>/.exec(await res.text());
    if (!m) throw new ApiError("UNAVAILABLE", "storage returned no upload id");
    return { providerUploadId: unxml(m[1] as string) };
  }

  async listParts(key: string, providerUploadId: string): Promise<PartInfo[]> {
    const parts: PartInfo[] = [];
    let marker = "0";
    for (let page = 0; page < 20; page++) {
      const res = await this.call(
        "GET",
        this.objectUrl(key, {
          uploadId: providerUploadId,
          "max-parts": "1000",
          "part-number-marker": marker,
        }),
      );
      if (res.status === 404) return []; // upload gone (aborted, expired or completed)
      if (!res.ok) await this.fail(res, "list of parts");
      const body = await res.text();
      for (const m of body.matchAll(/<Part>([\s\S]*?)<\/Part>/g)) {
        const part = m[1] as string;
        const n = /<PartNumber>(\d+)<\/PartNumber>/.exec(part);
        const size = /<Size>(\d+)<\/Size>/.exec(part);
        const etag = /<ETag>([^<]+)<\/ETag>/.exec(part);
        if (n && size && etag)
          parts.push({
            partNumber: Number(n[1]),
            size: Number(size[1]),
            etag: normEtag(unxml(etag[1] as string)),
          });
      }
      const next = /<NextPartNumberMarker>(\d+)<\/NextPartNumberMarker>/.exec(body);
      if (!/<IsTruncated>true<\/IsTruncated>/.test(body) || !next) break;
      marker = next[1] as string;
    }
    return parts.sort((a, b) => a.partNumber - b.partNumber);
  }

  async completeMultipart(
    key: string,
    providerUploadId: string,
    parts: { partNumber: number; etag: string }[],
  ): Promise<{ size: number }> {
    const body = `<CompleteMultipartUpload>${[...parts]
      .sort((a, b) => a.partNumber - b.partNumber)
      .map(
        (p) =>
          `<Part><PartNumber>${p.partNumber}</PartNumber><ETag>"${xml(normEtag(p.etag))}"</ETag></Part>`,
      )
      .join("")}</CompleteMultipartUpload>`;
    const res = await this.call("POST", this.objectUrl(key, { uploadId: providerUploadId }), {
      headers: { "content-type": "application/xml" },
      body,
    });
    const text = await res.text();
    // S3 can answer 200 with an <Error> document when completion fails after the response started.
    if (!res.ok || /<Error>/.test(text)) {
      if (
        res.status === 400 ||
        res.status === 404 ||
        /InvalidPart|NoSuchUpload|EntityTooSmall/.test(text)
      ) {
        const e = new ApiError("UPLOAD_INCOMPLETE", "storage rejected the parts");
        const { detail } = await this.failure(res, text);
        throw Object.assign(e, { detail: `completion: ${detail}` });
      }
      const e = new ApiError("UNAVAILABLE", `storage error ${res.status}`);
      const { detail } = await this.failure(res, text);
      throw Object.assign(e, { detail: `completion: ${detail}` });
    }
    const head = await this.head(key);
    return { size: head?.size ?? 0 };
  }

  async abortMultipart(key: string, providerUploadId: string): Promise<void> {
    const res = await this.call("DELETE", this.objectUrl(key, { uploadId: providerUploadId }));
    if (!res.ok && res.status !== 404) await this.fail(res, "abort of a multipart upload");
  }

  // ---- reads, tags, delete --------------------------------------------------------------------------------------------

  async head(key: string): Promise<{ size: number } | null> {
    const res = await this.call("HEAD", this.objectUrl(key));
    if (res.status === 404) return null;
    if (!res.ok) await this.fail(res, "head");
    return { size: Number(res.headers.get("content-length") ?? 0) };
  }

  async read(key: string, range?: ByteRange): Promise<ReadableStream<Uint8Array>> {
    const res = await this.call(
      "GET",
      this.objectUrl(key),
      range ? { headers: { range: `bytes=${range.start}-${range.end}` } } : {},
    );
    if (!res.ok || !res.body) await this.fail(res, "read");
    return res.body as ReadableStream<Uint8Array>;
  }

  async retag(key: string, blobClass: BlobClass): Promise<void> {
    if (this.o.flavor === "gcs") return this.retagGcs(key, blobClass);
    const body = `<Tagging><TagSet><Tag><Key>liro-class</Key><Value>${xml(blobClass)}</Value></Tag></TagSet></Tagging>`;
    const res = await this.call("PUT", this.objectUrl(key, { tagging: "" }), {
      headers: { "content-type": "application/xml" },
      body,
    });
    if (!res.ok) await this.fail(res, "tagging");
  }

  /** Moves the custom time forward through the JSON API (an OAuth token of the service account; HMAC keys cannot call it). */
  private async retagGcs(key: string, blobClass: BlobClass): Promise<void> {
    if (!BLOB_KEY_RE.test(key)) throw new ApiError("BAD_REQUEST", "bad storage key");
    const doFetch = this.doFetch;
    const token = await (this.o.gcsToken ?? (() => metadataToken(doFetch)))();
    const url = `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(this.o.bucket)}/o/${encodeURIComponent(key)}`;
    let res: Response;
    try {
      res = await doFetch(url, {
        method: "PATCH",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ customTime: customTimeFor(blobClass, this.o.clock.now()) }),
        signal: AbortSignal.timeout(15_000),
      });
    } catch {
      throw new ApiError("UNAVAILABLE", "storage is unavailable");
    }
    if (!res.ok) await this.fail(res, "custom time");
  }

  async delete(key: string): Promise<void> {
    const res = await this.call("DELETE", this.objectUrl(key));
    if (!res.ok && res.status !== 404) await this.fail(res, "delete");
  }
}
