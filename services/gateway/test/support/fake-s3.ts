// An in-memory S3 subset for unit tests. It is strict on purpose: it re-computes every SigV4 signature (query or header)
// with aws4fetch's signer and rejects a mismatch or an expired URL, enforces the 5 MiB minimum part size, part order and
// ETags, write-once PUTs (If-None-Match), and records object tags so lifecycle tests can look at them.
import { createHash } from "node:crypto";
import { AwsV4Signer } from "aws4fetch";
import type { Clock } from "../../src/clock.js";

interface Obj {
  bytes: Uint8Array;
  tags: Map<string, string>;
}
interface Upload {
  key: string;
  tags: Map<string, string>;
  parts: Map<number, { bytes: Uint8Array; etag: string }>;
}

export interface FakeS3Options {
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  clock: Clock;
  minPartSize?: number;
  /** Answer requests that carry an Origin header the way a bucket with a CORS rule does. */
  cors?: { origin: string; exposeEtag: boolean };
}

const md5 = (b: Uint8Array): string => createHash("md5").update(b).digest("hex");
const xmlResponse = (body: string, status = 200): Response =>
  new Response(body, { status, headers: { "content-type": "application/xml" } });
const err = (status: number, code: string): Response =>
  xmlResponse(`<Error><Code>${code}</Code></Error>`, status);

function parseTagging(h: string | null): Map<string, string> {
  const m = new Map<string, string>();
  if (h) for (const [k, v] of new URLSearchParams(h)) m.set(k, v);
  return m;
}

export class FakeS3 {
  readonly objects = new Map<string, Obj>();
  readonly uploads = new Map<string, Upload>();
  readonly requests: { method: string; key: string; query: string }[] = [];
  private nextUpload = 1;
  private readonly minPart: number;

  constructor(private readonly o: FakeS3Options) {
    this.minPart = o.minPartSize ?? 5 * 1024 * 1024;
  }

  tags(key: string): Record<string, string> | undefined {
    const ob = this.objects.get(key);
    return ob ? Object.fromEntries(ob.tags) : undefined;
  }

  readonly fetch = async (input: Request | string | URL, init?: RequestInit): Promise<Response> => {
    const req = input instanceof Request ? input : new Request(input, init);
    const res = await this.handle(req);
    const origin = req.headers.get("origin");
    if (this.o.cors && origin === this.o.cors.origin) {
      res.headers.set("access-control-allow-origin", origin);
      if (this.o.cors.exposeEtag) res.headers.set("access-control-expose-headers", "ETag");
    }
    return res;
  };

  // ---- signature check --------------------------------------------------------------------------------------------

  private async authentic(req: Request, body: Uint8Array): Promise<Response | null> {
    const url = new URL(req.url);
    const q = url.searchParams;
    const common = {
      accessKeyId: this.o.accessKeyId,
      secretAccessKey: this.o.secretAccessKey,
      region: this.o.region,
      service: "s3",
    };
    if (q.has("X-Amz-Signature")) {
      const given = q.get("X-Amz-Signature");
      const date = q.get("X-Amz-Date") ?? "";
      const expires = Number(q.get("X-Amz-Expires"));
      const t =
        Date.parse(
          date.replace(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/, "$1-$2-$3T$4:$5:$6Z"),
        ) / 1000;
      if (!Number.isFinite(t) || this.o.clock.now() > t + expires) return err(403, "AccessDenied");
      const signedNames = (q.get("X-Amz-SignedHeaders") ?? "").split(";");
      const headers = new Headers();
      for (const n of signedNames)
        if (n !== "host" && req.headers.has(n)) headers.set(n, req.headers.get(n) as string);
      for (const n of signedNames)
        if (n !== "host" && !req.headers.has(n)) return err(403, "SignatureDoesNotMatch");
      const bare = new URL(url);
      for (const k of [...bare.searchParams.keys()])
        if (k.startsWith("X-Amz-") && k !== "X-Amz-Expires") bare.searchParams.delete(k);
      const signer = new AwsV4Signer({
        ...common,
        method: req.method,
        url: bare.toString(),
        headers,
        signQuery: true,
        allHeaders: true,
        datetime: date,
      });
      const signed = await signer.sign();
      return signed.url.searchParams.get("X-Amz-Signature") === given
        ? null
        : err(403, "SignatureDoesNotMatch");
    }
    const auth = req.headers.get("authorization");
    if (!auth?.startsWith("AWS4-HMAC-SHA256")) return err(403, "AccessDenied");
    const headers = new Headers(req.headers);
    headers.delete("authorization");
    const signer = new AwsV4Signer({
      ...common,
      method: req.method,
      url: req.url,
      headers,
      body: body.length ? body : undefined,
      datetime: req.headers.get("x-amz-date") ?? undefined,
    });
    const signed = await signer.sign();
    return signed.headers.get("authorization") === auth ? null : err(403, "SignatureDoesNotMatch");
  }

  // ---- request handling --------------------------------------------------------------------------------------------

  private async handle(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const prefix = `/${this.o.bucket}/`;
    if (!url.pathname.startsWith(prefix)) return err(404, "NoSuchBucket");
    const key = decodeURIComponent(url.pathname.slice(prefix.length));
    const q = url.searchParams;
    this.requests.push({
      method: req.method,
      key,
      query: [...q.keys()].filter((k) => !k.startsWith("X-Amz-")).join("&"),
    });
    const body = new Uint8Array(await req.arrayBuffer());

    const bad = await this.authentic(req, body);
    if (bad) return bad;
    const declared = req.headers.get("content-length");
    if (declared !== null && Number(declared) !== body.length) return err(400, "IncompleteBody");

    const uploadId = q.get("uploadId");
    switch (req.method) {
      case "POST": {
        if (q.has("uploads")) {
          const id = `upload-${this.nextUpload++}`;
          this.uploads.set(id, {
            key,
            tags: parseTagging(req.headers.get("x-amz-tagging")),
            parts: new Map(),
          });
          return xmlResponse(
            `<InitiateMultipartUploadResult><UploadId>${id}</UploadId></InitiateMultipartUploadResult>`,
          );
        }
        if (uploadId) return this.complete(key, uploadId, new TextDecoder().decode(body));
        return err(400, "InvalidRequest");
      }
      case "PUT": {
        if (q.has("tagging")) {
          const ob = this.objects.get(key);
          if (!ob) return err(404, "NoSuchKey");
          const tags = new Map<string, string>();
          for (const m of new TextDecoder()
            .decode(body)
            .matchAll(/<Key>([^<]*)<\/Key><Value>([^<]*)<\/Value>/g))
            tags.set(m[1] as string, m[2] as string);
          ob.tags = tags;
          return new Response(null, { status: 200 });
        }
        if (uploadId) {
          const up = this.uploads.get(uploadId);
          if (!up || up.key !== key) return err(404, "NoSuchUpload");
          const n = Number(q.get("partNumber"));
          if (!Number.isInteger(n) || n < 1 || n > 10_000) return err(400, "InvalidArgument");
          const etag = `"${md5(body)}"`;
          up.parts.set(n, { bytes: body, etag });
          return new Response(null, { status: 200, headers: { etag } });
        }
        if (req.headers.get("if-none-match") === "*" && this.objects.has(key))
          return err(412, "PreconditionFailed");
        this.objects.set(key, {
          bytes: body,
          tags: parseTagging(req.headers.get("x-amz-tagging")),
        });
        return new Response(null, { status: 200, headers: { etag: `"${md5(body)}"` } });
      }
      case "GET":
      case "HEAD": {
        if (uploadId) return this.listParts(key, uploadId, q);
        const ob = this.objects.get(key);
        if (!ob) return err(404, "NoSuchKey");
        return this.serve(req, ob);
      }
      case "DELETE": {
        if (uploadId) {
          if (!this.uploads.delete(uploadId)) return err(404, "NoSuchUpload");
          return new Response(null, { status: 204 });
        }
        this.objects.delete(key);
        return new Response(null, { status: 204 });
      }
      default:
        return err(405, "MethodNotAllowed");
    }
  }

  private serve(req: Request, ob: Obj): Response {
    const total = ob.bytes.length;
    const base: Record<string, string> = { "accept-ranges": "bytes", etag: `"${md5(ob.bytes)}"` };
    const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get("range") ?? "");
    if (m) {
      const start = m[1] === "" ? Math.max(0, total - Number(m[2])) : Number(m[1]);
      const end = m[1] === "" || m[2] === "" ? total - 1 : Math.min(Number(m[2]), total - 1);
      if (start > end || start >= total) return new Response(null, { status: 416 });
      const slice = ob.bytes.slice(start, end + 1);
      return new Response(req.method === "HEAD" ? null : slice, {
        status: 206,
        headers: {
          ...base,
          "content-length": String(slice.length),
          "content-range": `bytes ${start}-${end}/${total}`,
        },
      });
    }
    return new Response(req.method === "HEAD" ? null : ob.bytes, {
      status: 200,
      headers: { ...base, "content-length": String(total) },
    });
  }

  private listParts(key: string, uploadId: string, q: URLSearchParams): Response {
    const up = this.uploads.get(uploadId);
    if (!up || up.key !== key) return err(404, "NoSuchUpload");
    const marker = Number(q.get("part-number-marker") ?? 0);
    const max = Number(q.get("max-parts") ?? 1000);
    const all = [...up.parts.entries()].filter(([n]) => n > marker).sort((a, b) => a[0] - b[0]);
    const page = all.slice(0, max);
    const truncated = all.length > page.length;
    const items = page
      .map(
        ([n, p]) =>
          `<Part><PartNumber>${n}</PartNumber><ETag>${p.etag.replace(/"/g, "&quot;")}</ETag><Size>${p.bytes.length}</Size></Part>`,
      )
      .join("");
    const next = truncated
      ? `<NextPartNumberMarker>${page[page.length - 1]?.[0]}</NextPartNumberMarker>`
      : "";
    return xmlResponse(
      `<ListPartsResult><IsTruncated>${truncated}</IsTruncated>${next}${items}</ListPartsResult>`,
    );
  }

  private complete(key: string, uploadId: string, xml: string): Response {
    const up = this.uploads.get(uploadId);
    if (!up || up.key !== key) return err(404, "NoSuchUpload");
    const listed = [
      ...xml.matchAll(/<Part><PartNumber>(\d+)<\/PartNumber><ETag>([^<]*)<\/ETag><\/Part>/g),
    ].map((m) => ({
      n: Number(m[1]),
      etag: (m[2] as string).replace(/&quot;/g, '"'),
    }));
    if (listed.length === 0) return err(400, "MalformedXML");
    const chunks: Uint8Array[] = [];
    let prev = 0;
    for (const [i, p] of listed.entries()) {
      const have = up.parts.get(p.n);
      if (p.n <= prev || !have || have.etag !== p.etag) return err(400, "InvalidPart");
      if (i < listed.length - 1 && have.bytes.length < this.minPart)
        return err(400, "EntityTooSmall");
      prev = p.n;
      chunks.push(have.bytes);
    }
    const bytes = new Uint8Array(chunks.reduce((a, c) => a + c.length, 0));
    let off = 0;
    for (const c of chunks) {
      bytes.set(c, off);
      off += c.length;
    }
    this.objects.set(key, { bytes, tags: up.tags });
    this.uploads.delete(uploadId);
    return xmlResponse(
      "<CompleteMultipartUploadResult><ETag>x</ETag></CompleteMultipartUploadResult>",
    );
  }
}
