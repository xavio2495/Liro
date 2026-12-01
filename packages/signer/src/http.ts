import { policyFetch } from "@liro/envelope";
import { SignerError } from "./config.js";
import { NETWORK_POLICY } from "./policy.js";
import { retryAsync } from "./retry.js";

/** Test seam for the clock-bound parts of the policy (so tests need neither real backoff nor a 15 s timeout). */
export const timing: { sleep: (ms: number) => Promise<void>; requestTimeoutMs: number } = {
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  requestTimeoutMs: NETWORK_POLICY.requestTimeoutMs,
};

/**
 * Every outbound request goes through here (REST, Tendermint RPC, and anything handed to the SDK as its fetch).
 * It is the envelope's policyFetch (the same timeout and redirect rules the web app uses) set to one attempt:
 * - it refuses redirects: a node (or whatever sits in front of it) that answers with a 3xx must not be able to
 *   bounce a read, or a signed tx, to a different host;
 * - it enforces the per-request timeout of NETWORK_POLICY, and still honours an abort signal the caller passes
 *   (the SDK passes its own), whichever fires first.
 */
export const safeFetch: typeof fetch = (input, init) =>
  // One attempt only: the retry layers are fetchJson (our reads, which also cover a body that stalls after the
  // headers) and the SDK's own helpers. Stacking policyFetch's retries on top would multiply the attempts (3 x 3 x 3).
  policyFetch({ policy: { attempts: 1, requestTimeoutMs: timing.requestTimeoutMs } })(input, init);

const TRANSIENT_STATUS = (s: number) => s === 408 || s === 425 || s === 429 || s >= 500;

export interface JsonResponse {
  status: number;
  /** The parsed body, or undefined when it was empty or not JSON. */
  json: unknown;
  text: string;
}

/**
 * One idempotent read with the policy's retries: a thrown network error or a transient HTTP status (408, 425,
 * 429, 5xx) is retried; anything else (200, 400, 404...) is returned at once for the caller to judge. After the
 * last attempt a thrown error becomes NETWORK_UNAVAILABLE and a transient status is returned as it is.
 */
export async function fetchJson(
  f: typeof fetch,
  url: string,
  init?: RequestInit,
): Promise<JsonResponse> {
  type Attempt = { ok: JsonResponse } | { error: unknown };
  const outcome = await retryAsync<Attempt>(
    async () => {
      try {
        const res = await f(url, {
          ...init,
          headers: { "user-agent": "liro-signer", ...init?.headers },
        });
        const text = await res.text();
        let json: unknown;
        try {
          json = text ? JSON.parse(text) : undefined;
        } catch {
          json = undefined;
        }
        return { ok: { status: res.status, json, text } };
      } catch (error) {
        return { error };
      }
    },
    (a) => "error" in a || TRANSIENT_STATUS(a.ok.status),
    {
      attempts: NETWORK_POLICY.attempts,
      baseDelayMs: NETWORK_POLICY.baseDelayMs,
      sleep: (ms) => timing.sleep(ms),
    },
  );
  if ("error" in outcome) {
    throw new SignerError("NETWORK_UNAVAILABLE", `GET ${url} failed: ${String(outcome.error)}`);
  }
  return outcome.ok;
}
