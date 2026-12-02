// Framework-free helpers for reading requests. Every JSON body route uses these so the rules are the same everywhere.
import { ApiError } from "./errors.js";

/** Reads a JSON body: application/json only (a cross-origin form post needs no preflight), size-capped while reading. */
export async function readJsonBody(req: Request, maxBytes = 64 * 1024): Promise<unknown> {
  if (!/^application\/json\s*(;.*)?$/i.test(req.headers.get("content-type") ?? "")) {
    throw new ApiError("UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json");
  }
  const declared = req.headers.get("content-length");
  if (declared !== null && Number(declared) > maxBytes) {
    throw new ApiError("TOO_LARGE", "request body is too large");
  }
  if (!req.body) throw new ApiError("BAD_REQUEST", "a JSON body is required");
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel();
      throw new ApiError("TOO_LARGE", "request body is too large");
    }
    chunks.push(value);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new ApiError("BAD_REQUEST", "body is not valid JSON");
  }
}

/** The bearer capability of a request, or UNAUTHORIZED. */
export function bearerOf(headers: Headers): string {
  const m = /^Bearer ([A-Za-z0-9_-]{1,128})$/.exec(headers.get("authorization") ?? "");
  if (!m) throw new ApiError("UNAUTHORIZED", "a bearer capability is required");
  return m[1] as string;
}

/**
 * The raw body of a request as text, cut off while it is READ when it passes `maxBytes` (a chunked body has no length to
 * look at). For endpoints that check a signature over the exact bytes before parsing anything.
 */
export async function readCappedText(req: Request, maxBytes: number): Promise<string> {
  const declared = req.headers.get("content-length");
  if (declared !== null && Number(declared) > maxBytes)
    throw new ApiError("TOO_LARGE", "request body is too large");
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel();
      throw new ApiError("TOO_LARGE", "request body is too large");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}
