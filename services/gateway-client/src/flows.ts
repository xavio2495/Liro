// Flows that sit on top of a GatewayClient and are the same for the web page and the CLI: starting an upload (solving
// the proof of work when the gateway asks for it), and a hash-checked read of a blob.
import type { InitUploadRequest, InitUploadResponse } from "@liro/gateway/api";
import { sha256 } from "@noble/hashes/sha2.js";
import { type GatewayClient, GatewayError } from "./client.js";
import { solvePow } from "./pow.js";
import { toHex } from "./tokens.js";

export interface StartOptions {
  signal?: AbortSignal;
  /** Hashes tried so far, for a progress indicator while the proof of work runs. */
  onPowProgress?: (tried: number) => void;
}

/**
 * Starts an upload. If the gateway requires proof of work, asks for a challenge sized to the upload, solves it
 * (cancellable, yielding), and sends the solution with the request. Nothing secret is involved: the challenge is public.
 */
export async function startUpload(
  gw: GatewayClient,
  req: InitUploadRequest,
  o: StartOptions = {},
): Promise<InitUploadResponse> {
  const config = await gw.config();
  if (!config.powRequired || req.pow) return gw.initUpload(req);
  const total = req.blobs.reduce((a, b) => a + b.size, 0);
  const ch = await gw.pow(total);
  const x = await solvePow(ch.challenge, ch.difficulty, {
    signal: o.signal,
    onProgress: o.onPowProgress,
  });
  return gw.initUpload({ ...req, pow: { challenge: ch.challenge, x } });
}

export interface ReadOptions {
  kind: "member" | "link" | "request";
  /** The 32-byte fetch token, base64url. */
  token: string;
  /** Bytes per ranged request (default 8 MiB). */
  chunkBytes?: number;
  /** Expected SHA-256 of the whole blob (hex). When given, the read fails with HASH_MISMATCH if it differs. */
  sha256?: string;
  signal?: AbortSignal;
  /** Receives each chunk in order; return nothing. Lets a page stream to disk without holding the blob. */
  onChunk?: (chunk: Uint8Array, offset: number) => void | Promise<void>;
  onProgress?: (bytes: number) => void;
}

/**
 * Reads a whole blob in ranges through short-lived presigned links, re-signing inside ONE download session (so the
 * download limit counts once), and optionally checking the whole-blob SHA-256. Integrity of what is decrypted comes from
 * the envelope's chunk root, never from this; the hash check only lets a client reject a wrong blob. Note that the check
 * runs after the last chunk: everything passed to `onChunk` is PROVISIONAL until this function resolves (the same rule as
 * the envelope's open algorithm), so a page that streams to disk must delete the file when it rejects.
 * Returns the total size; the bytes go to `onChunk`.
 */
export async function readBlob(
  gw: GatewayClient,
  blobId: string,
  size: number,
  o: ReadOptions,
): Promise<number> {
  const chunk = Math.max(1, o.chunkBytes ?? 8 * 1024 * 1024);
  let session: string | undefined;
  let link: Awaited<ReturnType<GatewayClient["mintToken"]>> | undefined;
  const hash = o.sha256 ? sha256.create() : null;
  const mint = async () => {
    link = await gw.mintToken(blobId, {
      kind: o.kind,
      token: o.token,
      ...(session ? { session } : {}),
    });
    session = link.session;
    return link;
  };
  for (let offset = 0; offset < size; offset += chunk) {
    if (o.signal?.aborted) throw o.signal.reason ?? new Error("cancelled");
    const range = { start: offset, end: Math.min(offset + chunk, size) - 1 };
    let l = link && link.url.expiresAt * 1000 > Date.now() + 5_000 ? link : await mint();
    let bytes: Uint8Array;
    try {
      bytes = await gw.getBlob(l.url, range);
    } catch (e) {
      if (!(e instanceof GatewayError && (e.status === 403 || e.code === "STORAGE_EXPIRED")))
        throw e;
      l = await mint(); // the link ran out mid-download: re-sign inside the same session
      bytes = await gw.getBlob(l.url, range);
    }
    if (bytes.length !== range.end - range.start + 1) {
      throw new GatewayError(
        "BAD_RESPONSE",
        "the storage returned a different number of bytes than asked",
        502,
      );
    }
    hash?.update(bytes);
    await o.onChunk?.(bytes, offset);
    o.onProgress?.(range.end + 1);
  }
  if (hash && toHex(hash.digest()) !== o.sha256) {
    throw new GatewayError("HASH_MISMATCH", "the blob does not match the expected SHA-256", 422);
  }
  return size;
}
