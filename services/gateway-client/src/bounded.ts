// Reads of untrusted answers are bounded: a hostile gateway or storage must not be able to make a page or the CLI
// allocate memory by sending more than was asked for.
import { GatewayError } from "./client.js";

export const MiB = 1024 * 1024;
/** An envelope is at most 8 MiB (a manifest, its signature and trailer). */
export const MAX_ENVELOPE_BYTES = 8 * MiB;
/** A roster sidecar: up to about 7 MB for 1,024 members, with room to spare. */
export const MAX_ROSTER_BYTES = 16 * MiB;
/** Any JSON answer of the gateway's own API. */
export const MAX_JSON_BYTES = 4 * MiB;
/** An error answer: a code and a short message. */
export const MAX_ERROR_BYTES = 64 * 1024;
/** A blob read with no range (never used by the download flow, which always asks for ranges). */
export const MAX_UNRANGED_BYTES = 256 * MiB;

const tooLarge = (what: string, cap: number): GatewayError =>
  new GatewayError("RESPONSE_TOO_LARGE", `${what} is larger than the ${cap} bytes allowed`, 502);

/**
 * Reads at most `cap` bytes of a response: refuses at once when Content-Length already exceeds the cap, and otherwise
 * counts while reading and cancels the stream the moment the cap is crossed.
 */
export async function readCapped(res: Response, cap: number, what: string): Promise<Uint8Array> {
  const declared = res.headers.get("content-length");
  if (declared !== null && Number(declared) > cap) {
    await res.body?.cancel().catch(() => {});
    throw tooLarge(what, cap);
  }
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > cap) {
      await reader.cancel().catch(() => {});
      throw tooLarge(what, cap);
    }
    chunks.push(value);
  }
  if (chunks.length === 1) return chunks[0] as Uint8Array;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}
