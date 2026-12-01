import { describe, expect, it } from "vitest";
import { NETWORK_POLICY } from "../src/config.js";
import { policyFetch, viemHttpOptions } from "../src/fetch-policy.js";

const res = (status: number, headers: Record<string, string> = {}) =>
  new Response("{}", { status, headers });

/** A fake fetch that answers from a script and records what it was called with. */
function script(...steps: Array<Response | Error | "hang">) {
  const calls: Array<{ init?: RequestInit }> = [];
  const f = (async (_input: unknown, init?: RequestInit) => {
    const step = steps[Math.min(calls.length, steps.length - 1)];
    calls.push({ init });
    if (step === "hang") {
      return new Promise<Response>((_, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), { once: true });
      });
    }
    if (step instanceof Error) throw step;
    return (step as Response).clone();
  }) as typeof fetch;
  return { f, calls };
}
const sleeps: number[] = [];
const make = (f: typeof fetch, policy = {}) =>
  policyFetch({ fetch: f, sleep: async (ms) => void sleeps.push(ms), random: () => 0.5, policy });

describe("policyFetch", () => {
  it("returns a good answer on the first try, with redirects refused", async () => {
    const { f, calls } = script(res(200));
    const r = await make(f)("https://x.test/a");
    expect(r.status).toBe(200);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.init?.redirect).toBe("error");
    expect(calls[0]?.init?.signal).toBeInstanceOf(AbortSignal);
  });

  it("retries a read twice on 503, with 400 ms then 800 ms backoff, and then succeeds", async () => {
    sleeps.length = 0;
    const { f, calls } = script(res(503), res(503), res(200));
    const r = await make(f)("https://x.test/a");
    expect(r.status).toBe(200);
    expect(calls).toHaveLength(NETWORK_POLICY.attempts);
    expect(sleeps).toEqual([400, 800]); // random() = 0.5 gives exactly base * 2^i
  });

  it("gives up after exactly the policy's attempts and returns the last response", async () => {
    sleeps.length = 0;
    const { f, calls } = script(res(503));
    const r = await make(f)("https://x.test/a");
    expect(r.status).toBe(503);
    expect(calls).toHaveLength(3);
    expect(sleeps).toHaveLength(2);
  });

  it("retries 429 and the other 5xx it names, but not 404, 400 or 501", async () => {
    for (const status of [429, 500, 502, 504]) {
      const { f, calls } = script(res(status), res(200));
      expect((await make(f)("https://x.test/a")).status).toBe(200);
      expect(calls, String(status)).toHaveLength(2);
    }
    for (const status of [400, 404, 501]) {
      const { f, calls } = script(res(status), res(200));
      expect((await make(f)("https://x.test/a")).status).toBe(status);
      expect(calls, String(status)).toHaveLength(1);
    }
  });

  it("never retries a request that sends (POST), even on 503", async () => {
    const { f, calls } = script(res(503), res(200));
    const r = await make(f)("https://x.test/a", { method: "POST", body: "{}" });
    expect(r.status).toBe(503);
    expect(calls).toHaveLength(1);
  });

  it("retries a network error, then throws the last error when the attempts run out", async () => {
    const { f, calls } = script(new TypeError("fetch failed"), res(200));
    expect((await make(f)("https://x.test/a")).status).toBe(200);
    expect(calls).toHaveLength(2);
    const dead = script(new TypeError("fetch failed"));
    await expect(make(dead.f)("https://x.test/a")).rejects.toThrow("fetch failed");
    expect(dead.calls).toHaveLength(3);
  });

  it("times out an attempt that hangs, and counts it as an attempt", async () => {
    const { f, calls } = script("hang");
    await expect(
      make(f, { requestTimeoutMs: 20, attempts: 2 })("https://x.test/a"),
    ).rejects.toBeDefined();
    expect(calls).toHaveLength(2);
  });

  it("does not retry when the caller aborts", async () => {
    const ctl = new AbortController();
    const { f, calls } = script("hang");
    const p = make(f, { requestTimeoutMs: 5_000 })("https://x.test/a", { signal: ctl.signal });
    ctl.abort(new Error("cancelled"));
    await expect(p).rejects.toThrow("cancelled");
    expect(calls).toHaveLength(1);
  });

  it("honours Retry-After, but never waits more than 5 s for it", async () => {
    sleeps.length = 0;
    const { f } = script(
      res(503, { "retry-after": "2" }),
      res(503, { "retry-after": "999" }),
      res(200),
    );
    await make(f)("https://x.test/a");
    expect(sleeps).toEqual([2000, 5000]);
  });

  it("jitters the backoff within ±25%", async () => {
    sleeps.length = 0;
    const { f } = script(res(503), res(200));
    await policyFetch({ fetch: f, sleep: async (ms) => void sleeps.push(ms), random: () => 0 })(
      "https://x.test/a",
    );
    expect(sleeps[0]).toBe(300); // 400 × 0.75
    sleeps.length = 0;
    const second = script(res(503), res(200));
    await policyFetch({
      fetch: second.f,
      sleep: async (ms) => void sleeps.push(ms),
      random: () => 1,
    })("https://x.test/a");
    expect(sleeps[0]).toBe(500); // 400 × 1.25
  });

  it("viemHttpOptions mirrors the policy (retries = attempts - 1) and refuses redirects", () => {
    expect(viemHttpOptions()).toEqual({
      timeout: 15_000,
      retryCount: 2,
      retryDelay: 400,
      fetchOptions: { redirect: "error" },
    });
  });
});

describe("policyFetch options", () => {
  it("accepts any numbers, not only the shipped policy's literals (a caller may ask for one attempt)", async () => {
    const { f, calls } = script(res(503), res(200));
    const r = await policyFetch({
      fetch: f,
      policy: { attempts: 1, requestTimeoutMs: 1000, baseDelayMs: 1 },
      sleep: async () => {},
    })("https://x.test/a");
    expect(r.status).toBe(503);
    expect(calls).toHaveLength(1);
  });
});
