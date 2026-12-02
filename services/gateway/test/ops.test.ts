import { hmacHex } from "@liro/service-kit";
import { afterEach, describe, expect, it } from "vitest";
import { createOpsApp, runTick } from "../src/ops.js";
import { type Harness, makeHarness } from "./support/harness.js";

const ADMIN = "o".repeat(40);
const live: Harness[] = [];
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});
const mk = (env: Record<string, string> = {}) => {
  const h = makeHarness({ env });
  live.push(h);
  return h;
};
const quiet = () => {};

describe("the tick", () => {
  it("runs the sweep, the verifier and the outbox once, and says what it did", async () => {
    const h = mk();
    const r = await runTick(h.gw, quiet);
    expect(Object.keys(r).sort()).toEqual(["outbox", "sweep", "verify"]);
  });

  it("a second tick that starts while the first is running does nothing, and one after it has finished runs again", async () => {
    const h = mk();
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const slow = {
      ...h.gw,
      sweepAll: async () => (await gate, { blobs: {}, documents: {} }),
    } as typeof h.gw;
    const first = runTick(slow, quiet);
    await Promise.resolve();
    expect(await runTick(h.gw, quiet)).toEqual({ skipped: "another tick is running" });
    release();
    await first;
    expect(Object.keys(await runTick(h.gw, quiet))).toContain("sweep");
  });

  it("one failing step does not stop the others, and the lock is let go", async () => {
    const h = mk();
    const logged: string[] = [];
    const broken = {
      ...h.gw,
      sweepAll: async () => {
        throw new Error("storage down");
      },
    } as typeof h.gw;
    const r = await runTick(broken, (e, f) => logged.push(`${e}:${f?.step}`));
    expect(r.sweep).toBe("error");
    expect("verify" in r).toBe(true);
    expect(logged).toEqual(["tick_step_error:sweep"]);
    expect(Object.keys(await runTick(h.gw, quiet))).toContain("sweep"); // not left locked
  });
});

describe("the ops app", () => {
  it("answers the tick, and has no public route", async () => {
    const h = mk();
    const ops = createOpsApp({ gw: h.gw, adminSecret: null, clock: h.clock, log: quiet });
    const t = await ops.request("/v1/ops/tick", { method: "POST" });
    expect(t.status).toBe(200);
    for (const p of ["/v1/config", "/v1/uploads", "/v1/blobs/x/token"]) {
      expect((await ops.request(p, { method: "POST" })).status).toBe(404);
    }
    expect((await ops.request("/v1/admin/takedown", { method: "POST", body: "{}" })).status).toBe(
      404,
    ); // no secret: no admin door
    expect((await ops.request("/healthz")).status).toBe(204);
  });

  it("carries the takedown, signed with the admin secret, and refuses it unsigned", async () => {
    const h = mk();
    const ops = createOpsApp({ gw: h.gw, adminSecret: ADMIN, clock: h.clock, log: quiet });
    const raw = JSON.stringify({ docId: "d".repeat(64), action: "restore" });
    const ts = String(h.clock.now());
    const ok = await ops.request("/v1/admin/takedown", {
      method: "POST",
      headers: { "x-liro-timestamp": ts, "x-liro-signature": hmacHex(ADMIN, `${ts}.${raw}`) },
      body: raw,
    });
    expect(ok.status).toBe(200);
    const bad = await ops.request("/v1/admin/takedown", {
      method: "POST",
      headers: { "x-liro-timestamp": String(h.clock.now() + 1), "x-liro-signature": "00" },
      body: raw,
    });
    expect(bad.status).toBeGreaterThanOrEqual(401);
  });
});

describe("configuration for a host that scales to zero", () => {
  it("DATABASE_URL needs a shared ABUSE_SECRET, BACKGROUND is timers or tick, and a plain-text database URL is refused", async () => {
    const { parseConfig } = await import("../src/config.js");
    const base = {
      LIRO_PROFILE: "dev",
      DATABASE_URL: "postgres://u:p@/d?host=/cloudsql/x:y:z",
    };
    expect(() => parseConfig(base)).toThrow(/ABUSE_SECRET/);
    expect(() => parseConfig({ ...base, ABUSE_SECRET: "short" })).toThrow(/32/);
    const ok = parseConfig({ ...base, ABUSE_SECRET: "a".repeat(40), BACKGROUND: "tick" });
    expect(ok.background).toBe("tick");
    expect(() =>
      parseConfig({ ...base, ABUSE_SECRET: "a".repeat(40), BACKGROUND: "cron" }),
    ).toThrow(/BACKGROUND/);
    expect(() => parseConfig({ LIRO_PROFILE: "dev", DATABASE_URL: "mysql://x" })).toThrow(
      /postgres/,
    );
  });
});
