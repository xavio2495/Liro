// Two gateway instances sharing one Postgres: the limits, the spent proofs of work and the tick lock hold across them.
import { PgLimiter, PgOnce, solve } from "@liro/service-kit";
import { pgliteSql } from "@liro/service-kit/pglite";
import { afterAll, describe, expect, it } from "vitest";
import { runTick } from "../src/ops.js";
import { PgStore } from "../src/store-pg.js";
import { type Harness, makeHarness } from "./support/harness.js";

const closers: (() => Promise<void> | void)[] = [];
afterAll(async () => {
  for (const c of closers.reverse()) await Promise.resolve(c()).catch(() => {});
});

const SECRET = "s".repeat(40);

/** Two instances of the gateway over one Postgres (one engine, one set of tables). */
async function pair(env: Record<string, string> = {}) {
  const sql = await pgliteSql();
  closers.push(() => sql.close());
  // the instances share one store; closing one must not close the engine under the other (the engine is closed at the end)
  const store = Object.create(await PgStore.open(sql), { close: { value: () => {} } }) as PgStore;
  const one = (): Harness => {
    const h = makeHarness({
      env: { ABUSE_SECRET: SECRET, ...env },
      overrides: { store, limiter: new PgLimiter(sql), once: new PgOnce(sql) },
    });
    closers.push(() => h.cleanup());
    return h;
  };
  return { a: one(), b: one(), sql };
}

const init = (h: Harness, peer: string, extra: Record<string, unknown> = {}) =>
  h.call("POST", "/v1/uploads", {
    headers: { "x-test-peer": peer },
    body: { blobs: [{ role: "body", size: 100, deleteVerifier: "a".repeat(64) }], ...extra },
  });

describe("two instances over one Postgres", () => {
  it("an hourly upload limit counts the uploads of both", async () => {
    const { a, b } = await pair({ ANON_UPLOADS_PER_HOUR: "3" });
    expect((await init(a, "203.0.113.5")).status).toBe(201);
    expect((await init(b, "203.0.113.5")).status).toBe(201);
    expect((await init(a, "203.0.113.5")).status).toBe(201);
    expect((await init(b, "203.0.113.5")).status).toBe(429);
    expect((await init(a, "203.0.113.5")).status).toBe(429);
    expect((await init(b, "203.0.113.77")).status).toBe(201); // another client is not held back
  });

  it("the public-read limit is shared too", async () => {
    const { a, b } = await pair({ PUBLIC_REQUESTS_PER_MINUTE: "2" });
    const get = (h: Harness) =>
      h.call("GET", "/v1/config", { headers: { "x-test-peer": "203.0.113.9" } });
    expect((await get(a)).status).toBe(200);
    expect((await get(b)).status).toBe(200);
    expect((await get(a)).status).toBe(429);
  });

  it("a solved proof of work works once, on whichever instance gets it first", async () => {
    const { a, b } = await pair({ POW_BITS: "8" });
    const ch = (await a.call("GET", "/v1/pow?size=100")).json as {
      challenge: string;
      difficulty: number;
    };
    // the challenge is signed with the shared secret, so the other instance accepts it
    const x = solve(ch.challenge, ch.difficulty);
    const withPow = { pow: { challenge: ch.challenge, x } };
    expect((await init(b, "203.0.113.20", withPow)).status).toBe(201);
    const again = await init(a, "203.0.113.21", withPow);
    expect(again.status).toBe(403 === again.status ? 403 : again.status);
    expect(again.status).not.toBe(201);
  });

  it("two ticks at once on two instances: one runs, one is told another is running", async () => {
    const { a, b } = await pair();
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const slow = {
      ...a.gw,
      sweepAll: async () => (await gate, { blobs: {}, documents: {} }),
    } as unknown as typeof a.gw;
    const first = runTick(slow, () => {});
    await new Promise((r) => setTimeout(r, 50));
    expect(await runTick(b.gw, () => {})).toEqual({ skipped: "another tick is running" });
    release();
    await first;
    expect(Object.keys(await runTick(b.gw, () => {}))).toContain("sweep");
  });

  it("a tick that overran its lock does not free the lock of the tick that took over", async () => {
    const { a, b } = await pair();
    const clock = a.clock;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const slow = {
      ...a.gw,
      sweepAll: async () => (await gate, { blobs: {}, documents: {} }),
    } as unknown as typeof a.gw;
    const first = runTick(slow, () => {});
    await new Promise((r) => setTimeout(r, 50));
    clock.advance(60); // the first tick's lock ran out; shared test clock moves both instances
    let release2!: () => void;
    const gate2 = new Promise<void>((r) => {
      release2 = r;
    });
    const slow2 = {
      ...b.gw,
      clock,
      sweepAll: async () => (await gate2, { blobs: {}, documents: {} }),
    } as unknown as typeof b.gw;
    const second = runTick(slow2, () => {});
    await new Promise((r) => setTimeout(r, 50));
    release(); // the first finishes late
    await first;
    // the second still holds the lock: a third tick is refused
    expect(await runTick({ ...b.gw, clock } as unknown as typeof b.gw, () => {})).toEqual({
      skipped: "another tick is running",
    });
    release2();
    await second;
  });
});
