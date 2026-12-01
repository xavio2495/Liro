// Local-filesystem BlobStorage for dev, tests and single-node self-hosts. The gateway itself serves the "presigned"
// URLs (handleRequest), signed with HMAC-SHA-256 and an expiry, so the browser code path is identical to S3.
// Config refuses this adapter in the production profile unless explicitly allowed (config.ts).
import { createHash, randomBytes } from "node:crypto";
import { createReadStream, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import {
  link,
  mkdir,
  open,
  readdir,
  readFile,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { Readable } from "node:stream";
import type { Clock } from "../clock.js";
import { BLOB_ID_RE, base32, hmacHex, randomId, safeEqual } from "../crypto.js";
import { ApiError } from "../errors.js";
import {
  BLOB_KEY_RE,
  type BlobClass,
  type BlobStorage,
  type ByteRange,
  type PartInfo,
  type PresignedRequest,
} from "./types.js";

const MAX_PARTS = 10_000;

export interface FsStorageOptions {
  root: string;
  /** Origin of the gateway as the browser sees it. */
  baseUrl: string;
  signingKey: Buffer;
  clock: Clock;
}

/** The signing key is random, created on first start, and kept in the data dir (0600). */
export function loadOrCreateFsKey(root: string): Buffer {
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const path = join(root, "fs-signing.key");
  if (existsSync(path)) {
    const k = Buffer.from(readFileSync(path, "utf8").trim(), "hex");
    if (k.length !== 32) throw new Error("fs-signing.key is corrupt");
    return k;
  }
  const key = randomBytes(32);
  writeFileSync(path, `${key.toString("hex")}\n`, { mode: 0o600, flag: "wx" });
  return key;
}

export class FsStorage implements BlobStorage {
  readonly kind = "fs" as const;
  private readonly root: string;
  private readonly baseUrl: string;
  private readonly key: Buffer;
  private readonly clock: Clock;

  constructor(o: FsStorageOptions) {
    this.root = o.root;
    this.baseUrl = o.baseUrl;
    this.key = o.signingKey;
    this.clock = o.clock;
    for (const d of ["blobs", "uploads", "tmp"])
      mkdirSync(join(this.root, d), { recursive: true, mode: 0o700 });
  }

  // ---- signing -----------------------------------------------------------------------------------------------

  private sig(op: string, subject: string, n: number, size: number, exp: number): string {
    return hmacHex(this.key, ["liro-fs-v1", op, subject, n, size, exp].join("\n"));
  }

  private signed(
    op: "put" | "part" | "get",
    params: Record<string, string>,
    subject: string,
    n: number,
    size: number,
    ttl: number,
  ) {
    const exp = this.clock.now() + ttl;
    const q = new URLSearchParams({
      ...params,
      e: String(exp),
      g: this.sig(op, subject, n, size, exp),
    });
    return { url: `${this.baseUrl}/v1/_fs/${op}?${q.toString()}`, exp };
  }

  async presignPut(
    key: string,
    o: { size: number; ttlSeconds: number; blobClass: BlobClass },
  ): Promise<PresignedRequest> {
    this.checkKey(key);
    const { url, exp } = this.signed(
      "put",
      { k: key, s: String(o.size) },
      key,
      0,
      o.size,
      o.ttlSeconds,
    );
    return { method: "PUT", url, headers: {}, expiresAt: exp };
  }

  async presignPart(
    _key: string,
    providerUploadId: string,
    partNumber: number,
    o: { size: number; ttlSeconds: number },
  ): Promise<PresignedRequest> {
    this.checkUid(providerUploadId);
    const { url, exp } = this.signed(
      "part",
      { u: providerUploadId, n: String(partNumber), s: String(o.size) },
      providerUploadId,
      partNumber,
      o.size,
      o.ttlSeconds,
    );
    return { method: "PUT", url, headers: {}, expiresAt: exp };
  }

  async presignGet(key: string, o: { ttlSeconds: number }): Promise<PresignedRequest> {
    this.checkKey(key);
    const { url, exp } = this.signed("get", { k: key }, key, 0, 0, o.ttlSeconds);
    return { method: "GET", url, headers: {}, expiresAt: exp };
  }

  // ---- validation and paths ------------------------------------------------------------------------------------

  private checkKey(key: string): void {
    if (!BLOB_KEY_RE.test(key)) throw new ApiError("BAD_REQUEST", "bad storage key");
  }
  private checkUid(uid: string): void {
    if (!BLOB_ID_RE.test(uid)) throw new ApiError("BAD_REQUEST", "bad upload id");
  }
  private blobPath(key: string): string {
    this.checkKey(key);
    return join(this.root, key);
  }
  private uploadDir(uid: string): string {
    this.checkUid(uid);
    return join(this.root, "uploads", uid);
  }
  private tmpPath(): string {
    return join(this.root, "tmp", base32(randomBytes(12)));
  }

  // ---- multipart ----------------------------------------------------------------------------------------------

  async createMultipart(
    _key: string,
    _o: { size: number; blobClass: BlobClass },
  ): Promise<{ providerUploadId: string }> {
    const providerUploadId = randomId();
    await mkdir(this.uploadDir(providerUploadId), { recursive: true, mode: 0o700 });
    return { providerUploadId };
  }

  async listParts(_key: string, providerUploadId: string): Promise<PartInfo[]> {
    const dir = this.uploadDir(providerUploadId);
    let names: string[];
    try {
      names = await readdir(dir);
    } catch {
      return [];
    }
    const parts: PartInfo[] = [];
    for (const name of names) {
      const m = /^(\d+)\.meta$/.exec(name);
      if (!m) continue;
      try {
        const meta = JSON.parse(await readFile(join(dir, name), "utf8")) as {
          size: number;
          etag: string;
        };
        parts.push({ partNumber: Number(m[1]), size: meta.size, etag: meta.etag });
      } catch {
        // a meta file that is mid-write is a part that is not done yet
      }
    }
    return parts.sort((a, b) => a.partNumber - b.partNumber);
  }

  async completeMultipart(
    key: string,
    providerUploadId: string,
    parts: { partNumber: number; etag: string }[],
  ): Promise<{ size: number }> {
    const dir = this.uploadDir(providerUploadId);
    const have = new Map(
      (await this.listParts(key, providerUploadId)).map((p) => [p.partNumber, p]),
    );
    const ordered = [...parts].sort((a, b) => a.partNumber - b.partNumber);
    if (ordered.length === 0) throw new ApiError("UPLOAD_INCOMPLETE", "no parts");
    for (const [i, p] of ordered.entries()) {
      const h = have.get(p.partNumber);
      if (p.partNumber !== i + 1 || !h || !safeEqual(h.etag, p.etag)) {
        throw new ApiError("UPLOAD_INCOMPLETE", "parts missing or changed");
      }
    }
    const dest = this.blobPath(key);
    const tmp = this.tmpPath();
    let total = 0;
    const fh = await open(tmp, "wx", 0o600);
    try {
      for (const p of ordered) {
        const buf = await readFile(join(dir, `${p.partNumber}.part`));
        total += buf.length;
        await fh.write(buf);
      }
      await fh.sync();
    } catch (e) {
      await fh.close();
      await rm(tmp, { force: true });
      throw e;
    }
    await fh.close();
    await mkdir(join(dest, ".."), { recursive: true, mode: 0o700 });
    await rename(tmp, dest);
    await rm(dir, { recursive: true, force: true });
    return { size: total };
  }

  async abortMultipart(_key: string, providerUploadId: string): Promise<void> {
    await rm(this.uploadDir(providerUploadId), { recursive: true, force: true });
  }

  // ---- reads --------------------------------------------------------------------------------------------------

  async head(key: string): Promise<{ size: number } | null> {
    try {
      const s = await stat(this.blobPath(key));
      return s.isFile() ? { size: s.size } : null;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw e;
    }
  }

  async read(key: string, range?: ByteRange): Promise<ReadableStream<Uint8Array>> {
    const path = this.blobPath(key);
    await stat(path); // throws ENOENT as an error the caller maps
    const rs = range
      ? createReadStream(path, { start: range.start, end: range.end })
      : createReadStream(path);
    return Readable.toWeb(rs) as unknown as ReadableStream<Uint8Array>;
  }

  async retag(_key: string, _blobClass: BlobClass): Promise<void> {
    // The fs adapter has no lifecycle rules: the sweeper is the only deleter.
  }

  async delete(key: string): Promise<void> {
    await rm(this.blobPath(key), { force: true });
  }

  // ---- the "presigned" endpoints ---------------------------------------------------------------------------------

  /** Serves /v1/_fs/{put,part,get}. Throws ApiError; the app turns it into the JSON error body. */
  async handleRequest(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const op = url.pathname.slice("/v1/_fs/".length);
    const q = url.searchParams;
    const exp = Number(q.get("e"));
    const g = q.get("g") ?? "";
    if (!Number.isSafeInteger(exp) || !/^[0-9a-f]{64}$/.test(g))
      throw new ApiError("FORBIDDEN", "bad signature");

    if (op === "put" && req.method === "PUT") {
      const key = q.get("k") ?? "";
      const size = this.sizeParam(q.get("s"));
      this.verify("put", key, 0, size, exp, g);
      this.checkKey(key);
      const dest = this.blobPath(key);
      const { etag } = await this.writeBody(req, size, dest, true);
      return new Response(null, { status: 200, headers: { etag: `"${etag}"` } });
    }
    if (op === "part" && req.method === "PUT") {
      const uid = q.get("u") ?? "";
      const n = Number(q.get("n"));
      const size = this.sizeParam(q.get("s"));
      if (!Number.isSafeInteger(n) || n < 1 || n > MAX_PARTS)
        throw new ApiError("BAD_REQUEST", "bad part number");
      this.verify("part", uid, n, size, exp, g);
      const dir = this.uploadDir(uid);
      try {
        await stat(dir);
      } catch {
        throw new ApiError("NOT_FOUND", "not found");
      }
      const { etag } = await this.writeBody(req, size, join(dir, `${n}.part`), false);
      await writeFile(join(dir, `${n}.meta`), JSON.stringify({ size, etag }), { mode: 0o600 });
      return new Response(null, { status: 200, headers: { etag: `"${etag}"` } });
    }
    if (op === "get" && (req.method === "GET" || req.method === "HEAD")) {
      const key = q.get("k") ?? "";
      this.verify("get", key, 0, 0, exp, g);
      return this.serve(req, key);
    }
    throw new ApiError("NOT_FOUND", "not found");
  }

  private sizeParam(raw: string | null): number {
    const n = Number(raw);
    if (!Number.isSafeInteger(n) || n < 1) throw new ApiError("BAD_REQUEST", "bad size");
    return n;
  }

  private verify(
    op: string,
    subject: string,
    n: number,
    size: number,
    exp: number,
    g: string,
  ): void {
    if (exp <= this.clock.now()) throw new ApiError("FORBIDDEN", "url expired");
    if (!safeEqual(this.sig(op, subject, n, size, exp), g))
      throw new ApiError("FORBIDDEN", "bad signature");
  }

  /** Stream the body to a temp file, count and hash it, and publish atomically only if it is exactly `size` bytes. */
  private async writeBody(
    req: Request,
    size: number,
    dest: string,
    mkParent: boolean,
  ): Promise<{ etag: string }> {
    const declared = req.headers.get("content-length");
    if (declared !== null && Number(declared) !== size)
      throw new ApiError("BAD_REQUEST", "content-length does not match the signed size");
    if (!req.body) throw new ApiError("BAD_REQUEST", "empty body");
    const tmp = this.tmpPath();
    const fh = await open(tmp, "wx", 0o600);
    const hash = createHash("sha256");
    let total = 0;
    try {
      const reader = req.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > size) throw new ApiError("BAD_REQUEST", "body larger than the signed size");
        hash.update(value);
        await fh.write(value);
      }
      if (total !== size) throw new ApiError("BAD_REQUEST", "body smaller than the signed size");
      await fh.sync();
    } catch (e) {
      await fh.close();
      await rm(tmp, { force: true });
      throw e;
    }
    await fh.close();
    try {
      if (mkParent) {
        // single-request upload: write-once. An exclusive link refuses to replace an object that is already there.
        await mkdir(join(dest, ".."), { recursive: true, mode: 0o700 });
        await link(tmp, dest);
        await rm(tmp, { force: true });
      } else {
        await rename(tmp, dest);
      }
    } catch (e) {
      await rm(tmp, { force: true });
      if ((e as NodeJS.ErrnoException).code === "EEXIST")
        throw new ApiError("CONFLICT", "object already uploaded");
      throw e;
    }
    return { etag: hash.digest("hex") };
  }

  private async serve(req: Request, key: string): Promise<Response> {
    const info = await this.head(key);
    if (!info) throw new ApiError("NOT_FOUND", "not found");
    const base: Record<string, string> = {
      "content-type": "application/octet-stream",
      "cache-control": "no-store",
      "accept-ranges": "bytes",
    };
    const range = parseRange(req.headers.get("range"), info.size);
    if (range === "unsatisfiable") {
      return new Response(null, {
        status: 416,
        headers: { ...base, "content-range": `bytes */${info.size}` },
      });
    }
    const status = range ? 206 : 200;
    const r = range ?? { start: 0, end: info.size - 1 };
    const headers = { ...base, "content-length": String(r.end - r.start + 1) };
    if (range)
      Object.assign(headers, { "content-range": `bytes ${r.start}-${r.end}/${info.size}` });
    if (req.method === "HEAD") return new Response(null, { status, headers });
    return new Response(await this.read(key, range ?? undefined), { status, headers });
  }
}

/** One `bytes=` range. Multiple ranges and malformed headers are ignored (full body), as RFC 9110 allows. */
export function parseRange(
  header: string | null,
  size: number,
): ByteRange | "unsatisfiable" | null {
  if (!header) return null;
  const m = /^bytes=(\d*)-(\d*)$/.exec(header.trim());
  if (!m || (m[1] === "" && m[2] === "")) return null;
  let start: number;
  let end: number;
  if (m[1] === "") {
    const suffix = Number(m[2]);
    if (suffix === 0) return "unsatisfiable";
    start = Math.max(0, size - suffix);
    end = size - 1;
  } else {
    start = Number(m[1]);
    end = m[2] === "" ? size - 1 : Math.min(Number(m[2]), size - 1);
  }
  if (start >= size || start > end) return "unsatisfiable";
  return { start, end };
}
