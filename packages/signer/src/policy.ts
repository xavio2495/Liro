import { NETWORK_POLICY as SHARED_POLICY } from "@liro/envelope";
import { http } from "viem";

/**
 * THE network policy of liro-signer: one set of numbers, used by every outbound call.
 *
 *   per-request timeout   15 s      safeFetch (REST, Tendermint RPC, anything handed to the SDK) and viem's
 *                                   `timeout` both use it. The public gateway answers in well under a second
 *                                   when healthy, so 15 s is "something is wrong", not "slow".
 *   attempts              3         the first try plus two retries, for idempotent reads only:
 *                                   - our own reads (`fetchJson`, simulate): 400 ms, then 800 ms;
 *                                   - viem reads: retryCount 2, retryDelay 400 (viem doubles it);
 *                                   - SDK helpers (pqc status, window): the SDK's own default of 2 retries
 *                                     after 250 ms. Not configurable through the helpers we call; the
 *                                     per-attempt timeout is still ours because the SDK calls our `fetch`.
 *                                   A request that SENDS something (a raw EVM tx) is never retried.
 *   worst case for a read 3 x 15 s + 1.2 s of backoff, about 46 s. Before this policy a stalled gateway could
 *                                   hold the CLI for ~300 s per request (Node's default).
 *   inclusion wait        60 s      how long a broadcast tx is waited for, on both lanes. cosmjs (Cosmos lane,
 *                                   fixed inside the SDK) already waits 60 s; the EVM lane used 90 s. Measured
 *                                   block time on diana is 1.46 s, so 60 s is about 40 blocks.
 *   inclusion poll        1.5 s     about one block; viem's default of 4 s would add up to 2.5 blocks of lag.
 */
/** The one policy lives in @liro/envelope (the web app uses the same numbers); this file documents it and builds the viem transport from it. */
export const NETWORK_POLICY = Object.freeze({ ...SHARED_POLICY });

/**
 * The one way the CLI builds a viem HTTP transport. `retry: false` is for anything that sends a transaction:
 * a resend of the same raw tx is answered "already known" and would hide that the first one went through.
 */
export function evmTransport(url: string, opts: { retry?: boolean } = {}) {
  const retry = opts.retry ?? true;
  return http(url, {
    timeout: NETWORK_POLICY.requestTimeoutMs,
    retryCount: retry ? NETWORK_POLICY.attempts - 1 : 0,
    retryDelay: NETWORK_POLICY.baseDelayMs,
    fetchOptions: { redirect: "error" },
  });
}
