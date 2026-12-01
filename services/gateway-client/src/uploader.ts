// Uploads one blob through the gateway, whatever its size: a single request, or parts a few at a time. It resumes from
// what the storage already holds (the gateway's list of parts is the only truth), re-signs links that ran out, treats
// "already uploaded" as done, and reports progress in bytes. Retrying is done here, where a repeat of one part is
// known to be safe; the shared network policy never retries a write.
import { type GatewayClient, GatewayError, type InitUploadResponse } from "./client.js";

export type InitBlob = InitUploadResponse["blobs"][number];

export interface UploadOptions {
  /** Parts in flight at once. */
  concurrency?: number;
  /** Attempts per part (the first try included). */
  attempts?: number;
  signal?: AbortSignal;
  /** Called with the total bytes uploaded for this blob so far. */
  onProgress?: (uploadedBytes: number) => void;
  /** Wait between attempts; injected so tests do not sleep. */
  sleep?: (ms: number) => Promise<void>;
}

export interface UploadedBlob {
  blobId: string;
  /** For the complete call: single mode needs none. */
  parts: { partNumber: number; etag: string }[];
}

const wait = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const transient = (e: unknown) =>
  e instanceof GatewayError
    ? e.status === 0 || e.status >= 500 || e.status === 429 || e.code === "HTTP_ERROR"
    : e instanceof TypeError; // a network failure from fetch

/**
 * Supplies one part's bytes on demand (`expectedSize` is what the gateway needs for that part), so a multi-GB blob never
 * has to sit in memory: read a slice of the file, or encrypt the next chunks, when the part is about to be sent.
 */
export type PartSource = (partNumber: number, expectedSize: number) => Promise<Uint8Array>;

export async function uploadBlob(
  gw: GatewayClient,
  uploadId: string,
  cap: string,
  blob: InitBlob,
  source: Uint8Array | PartSource,
  opts: UploadOptions & { size?: number } = {},
): Promise<UploadedBlob> {
  const totalSize = typeof source === "function" ? opts.size : source.length;
  if (totalSize === undefined) {
    throw new GatewayError("BAD_REQUEST", "a part source needs the total size (opts.size)", 400);
  }
  const bytes = { length: totalSize };
  const concurrency = Math.max(1, opts.concurrency ?? 3);
  const attempts = Math.max(1, opts.attempts ?? 3);
  const sleep = opts.sleep ?? wait;
  const expected = (n: number) =>
    n < blob.partCount ? blob.partSize : bytes.length - blob.partSize * (blob.partCount - 1);
  if (
    blob.mode === "single" ? bytes.length < 1 : bytes.length <= blob.partSize * (blob.partCount - 1)
  ) {
    throw new GatewayError(
      "BAD_REQUEST",
      "the data does not match the size that was announced",
      400,
    );
  }

  // What the storage already has: the resume source of truth.
  const status = await gw.uploadStatus(uploadId, cap);
  const mine = status.blobs.find((b) => b.blobId === blob.blobId);
  const done = new Map<number, string>();
  for (const p of mine?.parts ?? []) done.set(p.partNumber, p.etag);
  let alreadySingle = mine?.mode === "single" && mine.uploaded;

  let uploaded = 0;
  const countDone = () => {
    uploaded = 0;
    for (const n of done.keys()) uploaded += expected(n);
    if (alreadySingle) uploaded = bytes.length;
    opts.onProgress?.(uploaded);
  };
  countDone();

  // Presigned URLs: the first few came with the init call; any other is requested, and a stale one is re-signed.
  const urls = new Map<
    number,
    { url: Awaited<ReturnType<GatewayClient["partUrls"]>>["partUrls"][number] }
  >();
  blob.partUrls.forEach((u, i) => urls.set(i + 1, { url: u }));
  const fresh = async (n: number) => {
    const r = await gw.partUrls(uploadId, cap, blob.blobId, [n]);
    const u = r.partUrls[0];
    if (!u) throw new GatewayError("BAD_RESPONSE", "the service returned no upload link", 502);
    urls.set(n, { url: u });
    return u;
  };
  const urlFor = async (n: number) => {
    const have = urls.get(n)?.url;
    if (have && have.expiresAt * 1000 > Date.now() + 5_000) return have;
    return fresh(n);
  };

  const todo: number[] = [];
  for (let n = 1; n <= blob.partCount; n++)
    if (!done.has(n) && !(alreadySingle && n === 1)) todo.push(n);

  const sendPart = async (n: number) => {
    const start = (n - 1) * blob.partSize;
    const slice =
      typeof source === "function"
        ? await source(n, expected(n))
        : source.subarray(start, start + expected(n));
    if (slice.length !== expected(n)) {
      throw new GatewayError(
        "BAD_REQUEST",
        `part ${n} has ${slice.length} bytes, expected ${expected(n)}`,
        400,
      );
    }
    let lastError: unknown;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      if (opts.signal?.aborted) throw opts.signal.reason ?? new Error("cancelled");
      try {
        const etag = await gw.putPart(await urlFor(n), slice);
        done.set(n, etag);
        countDone();
        return;
      } catch (e) {
        if (e instanceof GatewayError && e.code === "ALREADY_UPLOADED") {
          if (blob.mode === "single") alreadySingle = true;
          else done.set(n, ""); // a multipart repeat: the status call on the next resume supplies the real ETag
          countDone();
          return;
        }
        if (e instanceof GatewayError && (e.code === "STORAGE_EXPIRED" || e.status === 403)) {
          urls.delete(n); // the link ran out: ask for a new one and try again
          lastError = e;
          continue;
        }
        if (!transient(e) || attempt === attempts) throw e;
        lastError = e;
        await sleep(400 * 2 ** (attempt - 1));
      }
    }
    throw lastError;
  };

  let next = 0;
  let failure: unknown;
  await Promise.all(
    Array.from({ length: Math.min(concurrency, todo.length) }, async () => {
      while (failure === undefined && next < todo.length) {
        const n = todo[next++] as number;
        try {
          await sendPart(n);
        } catch (e) {
          failure = e;
        }
      }
    }),
  );
  if (failure !== undefined) throw failure;

  // A repeat on a multipart blob reported "already there" without an ETag: take the real ones from the storage.
  if (blob.mode === "multipart" && [...done.values()].some((e) => e === "")) {
    const again = await gw.uploadStatus(uploadId, cap);
    for (const p of again.blobs.find((b) => b.blobId === blob.blobId)?.parts ?? [])
      done.set(p.partNumber, p.etag);
  }
  return {
    blobId: blob.blobId,
    parts:
      blob.mode === "single"
        ? []
        : [...done].sort((a, b) => a[0] - b[0]).map(([partNumber, etag]) => ({ partNumber, etag })),
  };
}
