import { NETWORK_POLICY } from "./config.js";

export interface PolicyFetchOptions {
  /** The fetch to wrap. Default: the platform's global `fetch`. */
  fetch?: typeof fetch;
  /** Override numbers from NETWORK_POLICY (tests; never loosen these in production code). */
  policy?: Partial<Pick<typeof NETWORK_POLICY, "requestTimeoutMs" | "attempts" | "baseDelayMs">>;
  /** Test seams. */
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
}

const RETRYABLE_STATUS = new Set([429, 500, 502, 503, 504]);
/** A server may ask for a longer pause; never wait more than this for it. */
const MAX_RETRY_AFTER_MS = 5_000;
const IDEMPOTENT = new Set(["GET", "HEAD"]);

const defaultSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * The one network policy for every read Liro makes over HTTP (NETWORK_POLICY): redirects are refused, every
 * attempt has a timeout, and an idempotent read (GET/HEAD) is retried on a network error, a timeout, 429 or 5xx,
 * with exponential backoff and jitter. Anything else (a POST, a 4xx) is sent exactly once. When the attempts run
 * out the last response is returned (the caller still checks `ok`) or the last error is thrown.
 * A caller's own abort is never retried.
 */
export function policyFetch(opts: PolicyFetchOptions = {}): typeof fetch {
  const base = opts.fetch ?? globalThis.fetch.bind(globalThis);
  const timeoutMs = opts.policy?.requestTimeoutMs ?? NETWORK_POLICY.requestTimeoutMs;
  const attempts = Math.max(1, opts.policy?.attempts ?? NETWORK_POLICY.attempts);
  const baseDelay = opts.policy?.baseDelayMs ?? NETWORK_POLICY.baseDelayMs;
  const sleep = opts.sleep ?? defaultSleep;
  const random = opts.random ?? Math.random;

  return async (input, init) => {
    const method = (
      init?.method ?? (input instanceof Request ? input.method : "GET")
    ).toUpperCase();
    const maxAttempts = IDEMPOTENT.has(method) ? attempts : 1;
    let lastError: unknown;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const timeout = AbortSignal.timeout(timeoutMs);
      const signal = init?.signal ? AbortSignal.any([timeout, init.signal]) : timeout;
      let retryAfterMs: number | undefined;
      try {
        const res = await base(input, { ...init, redirect: "error", signal });
        if (!RETRYABLE_STATUS.has(res.status) || attempt === maxAttempts - 1) return res;
        const ra = Number.parseInt(res.headers.get("retry-after") ?? "", 10);
        if (Number.isFinite(ra) && ra >= 0) retryAfterMs = Math.min(ra * 1000, MAX_RETRY_AFTER_MS);
        lastError = undefined;
      } catch (e) {
        if (init?.signal?.aborted) throw e; // the caller cancelled: that is an answer, not a failure to retry
        lastError = e;
        if (attempt === maxAttempts - 1) throw e;
      }
      const backoff = baseDelay * 2 ** attempt * (0.75 + 0.5 * random());
      await sleep(retryAfterMs ?? backoff);
    }
    throw lastError ?? new Error("unreachable");
  };
}

/** The viem http() options that mirror NETWORK_POLICY (viem does its own retrying for JSON-RPC, which may be a POST). */
export function viemHttpOptions() {
  return {
    timeout: NETWORK_POLICY.requestTimeoutMs,
    retryCount: NETWORK_POLICY.attempts - 1,
    retryDelay: NETWORK_POLICY.baseDelayMs,
    fetchOptions: { redirect: "error" as const },
  };
}
