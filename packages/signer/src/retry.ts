/**
 * One retry helper for the whole CLI: try `fn`, and while `isTransient(error-or-result)` says the failure is
 * worth another go, wait (exponential backoff) and try again. Anything else returns/throws immediately.
 */
export interface RetryOptions {
  /** Total tries, first one included. */
  attempts: number;
  /** Delay before the second try; doubles each time. */
  baseDelayMs: number;
  /** Test seam: replaces the real wait. */
  sleep?: (ms: number) => Promise<void>;
}

const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export async function retryAsync<T>(
  fn: (attempt: number) => Promise<T>,
  retryable: (outcome: T) => boolean,
  opts: RetryOptions,
): Promise<T> {
  const sleep = opts.sleep ?? realSleep;
  let last: T | undefined;
  for (let attempt = 1; attempt <= opts.attempts; attempt++) {
    last = await fn(attempt);
    if (!retryable(last) || attempt === opts.attempts) return last;
    await sleep(opts.baseDelayMs * 2 ** (attempt - 1));
  }
  return last as T;
}
