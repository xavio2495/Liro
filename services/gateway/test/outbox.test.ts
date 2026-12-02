import { hmacHex } from "@liro/service-kit";
import { afterEach, describe, expect, it } from "vitest";
import { ConfigError, parseConfig } from "../src/config.js";
import { bytes, download, type Harness, makeHarness, token, uploadOne } from "./support/harness.js";

const DAY = 86_400;
const live: Harness[] = [];
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});
const mk = (o: Parameters<typeof makeHarness>[0] = {}): Harness => {
  const h = makeHarness(o);
  live.push(h);
  return h;
};

interface Seen {
  url: string;
  headers: Headers;
  body: string;
}

function recorder(status = 200): {
  fetch: typeof fetch;
  seen: Seen[];
  setStatus(s: number): void;
  fail(): void;
} {
  const seen: Seen[] = [];
  let st = status;
  let failing = false;
  return {
    seen,
    setStatus: (s) => {
      st = s;
    },
    fail: () => {
      failing = true;
    },
    fetch: (async (url: string, init: RequestInit) => {
      if (failing) throw new Error("network down");
      seen.push({ url: String(url), headers: new Headers(init.headers), body: String(init.body) });
      return new Response(null, { status: st });
    }) as typeof fetch,
  };
}

describe("outbox delivery to the relay", () => {
  it("delivers download and expiry events, signed, at least once, with nothing secret in them", async () => {
    const rec = recorder();
    const h = mk({ overrides: { relayFetch: rec.fetch } });
    const u = await uploadOne(h, bytes(500), { ttlDays: 7 });
    await download(h, u);
    const r = await h.gw.deliver();
    expect(r).toEqual({ delivered: 1, failed: false });
    expect(rec.seen).toHaveLength(1);
    const call = rec.seen[0] as Seen;
    expect(call.url).toBe("http://relay.test/v1/internal/events");
    const ts = call.headers.get("x-liro-timestamp") as string;
    expect(call.headers.get("x-liro-signature")).toBe(
      hmacHex("s".repeat(40), `${ts}.${call.body}`),
    );
    const events = JSON.parse(call.body).events as {
      seq: number;
      kind: string;
      blobId: string;
      at: number;
    }[];
    expect(events.map((e) => e.kind)).toEqual(["download"]);
    expect(Object.keys(events[0] as object).sort()).toEqual([
      "at",
      "blobId",
      "kind",
      "seq",
      "watch",
    ]);
    expect(call.body).not.toContain(u.fetch.token);
    expect(call.body).not.toContain(u.cap);
    expect(await h.gw.store.pendingEvents(10)).toHaveLength(0);
    expect(await h.gw.deliver()).toEqual({ delivered: 0, failed: false }); // nothing twice
  });

  it("keeps events pending when the relay is down or refuses, and sends them later in order", async () => {
    const rec = recorder(503);
    const h = mk({ overrides: { relayFetch: rec.fetch } });
    const u = await uploadOne(h, bytes(300), { ttlDays: 7 });
    await download(h, u);
    h.clock.advance(5 * DAY + 100);
    await h.gw.sweepAll(); // adds the reminder
    expect(await h.gw.deliver()).toEqual({ delivered: 0, failed: true }); // 503
    rec.fail();
    expect(await h.gw.deliver()).toEqual({ delivered: 0, failed: true }); // network error
    expect(await h.gw.store.pendingEvents(10)).toHaveLength(2);
    const ok = recorder();
    const h2 = h; // same store, working relay
    const delivered = await (await import("../src/outbox.js")).deliverOutbox({
      url: "http://relay.test/x",
      secret: "s".repeat(40),
      gatewayId: "gateway-1",
      store: h2.gw.store,
      clock: h2.clock,
      fetch: ok.fetch,
    });
    expect(delivered.delivered).toBe(2);
    expect(
      (JSON.parse((ok.seen[0] as Seen).body).events as { kind: string }[]).map((e) => e.kind),
    ).toEqual(["download", "expiring"]);
  });

  it("records no events at all when no relay is configured", async () => {
    const h = mk({ env: { RELAY_WEBHOOK_URL: "", RELAY_WEBHOOK_SECRET: "" } });
    const u = await uploadOne(h, bytes(300));
    await download(h, u);
    expect(await h.gw.store.pendingEvents(10)).toHaveLength(0);
    expect(await h.gw.deliver()).toEqual({ delivered: 0, failed: false });
  });

  it("requires the URL and a long secret together, and https in production", () => {
    const base = { LIRO_PROFILE: "dev" };
    expect(() => parseConfig({ ...base, RELAY_WEBHOOK_URL: "http://r.test/x" })).toThrow(
      ConfigError,
    );
    expect(() => parseConfig({ ...base, RELAY_WEBHOOK_SECRET: "x".repeat(40) })).toThrow(
      ConfigError,
    );
    expect(() =>
      parseConfig({ ...base, RELAY_WEBHOOK_URL: "http://r.test/x", RELAY_WEBHOOK_SECRET: "short" }),
    ).toThrow(/32/);
    expect(
      parseConfig({
        ...base,
        RELAY_WEBHOOK_URL: "http://r.test/x",
        RELAY_WEBHOOK_SECRET: "x".repeat(40),
      }).relayWebhook?.url,
    ).toBe("http://r.test/x");
    const prod = {
      LIRO_PROFILE: "production",
      PUBLIC_BASE_URL: "https://g.eu",
      ALLOWED_ORIGINS: "https://a.eu",
      STORAGE: "fs",
      ALLOW_FS_IN_PRODUCTION: "true",
      MAX_TOTAL_BYTES: "1000000000",
      RELAY_WEBHOOK_SECRET: "x".repeat(40),
    };
    expect(() => parseConfig({ ...prod, RELAY_WEBHOOK_URL: "http://r.eu/x" })).toThrow(/https/);
  });
});

describe("metrics", () => {
  it("counts requests by route template, never by blob id, and never exposes tokens", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(300));
    await download(h, u);
    await h.call("GET", `/v1/blobs/${u.blobId}/meta`);
    await h.call("POST", `/v1/blobs/${u.blobId}/token`, {
      body: { kind: "link", token: "bad-token" },
    });
    const text = h.gw.metrics.render();
    expect(text).toContain(
      'liro_gateway_http_requests_total{method="GET",route="/v1/blobs/:blobId/meta",status="2xx"} 1',
    );
    expect(text).toContain('route="/v1/blobs/:blobId/token"');
    expect(text).toContain('liro_gateway_errors_total{code="NOT_FOUND"} 1');
    expect(text).toContain("liro_gateway_uploads_started_total 1");
    expect(text).toContain("liro_gateway_blobs_completed_total 1");
    expect(text).toContain("liro_gateway_downloads_total 1");
    expect(text).toContain("# TYPE liro_gateway_downloads_total counter");
    for (const secret of [u.blobId, u.fetch.token, u.del.token, u.cap, u.uploadId])
      expect(text).not.toContain(secret);
  });

  it("reports sweeper results and stored bytes", async () => {
    const h = mk();
    await uploadOne(h, bytes(1000), { ttlDays: 1 });
    await h.gw.sweepAll();
    expect(h.gw.metrics.render()).toContain('liro_gateway_stored_bytes{class="drop"} 1000');
    h.clock.advance(DAY + 1);
    await h.gw.sweepAll();
    const text = h.gw.metrics.render();
    expect(text).toContain("liro_gateway_blobs_expired_total 1");
    expect(text).toContain('liro_gateway_stored_bytes{class="drop"} 0');
    expect(text).toContain("liro_gateway_sweep_seconds");
  });
});

describe("outbox hardening (dev-tester, 58ad729)", () => {
  it("never follows a redirect with a signed body", async () => {
    let init: RequestInit | undefined;
    const h = mk({
      overrides: {
        relayFetch: (async (_u: string, i: RequestInit) => {
          init = i;
          return new Response(null, { status: 200 });
        }) as unknown as typeof fetch,
      },
    });
    const u = await uploadOne(h, bytes(100));
    await download(h, u);
    await h.gw.deliver();
    expect(init?.redirect).toBe("error");
  });

  it("sends a batch once even when two ticks overlap, and frees the relay's socket", async () => {
    let calls = 0;
    let cancelled = false;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const h = mk({
      overrides: {
        relayFetch: (async () => {
          calls++;
          await gate;
          return new Response(
            new ReadableStream({
              cancel() {
                cancelled = true;
              },
            }),
            { status: 200 },
          );
        }) as unknown as typeof fetch,
      },
    });
    const u = await uploadOne(h, bytes(100));
    await download(h, u);
    const first = h.gw.deliver();
    const second = await h.gw.deliver(); // overlaps the first: must not send again
    expect(second).toEqual({ delivered: 0, failed: false });
    release();
    expect((await first).delivered).toBe(1);
    expect(calls).toBe(1);
    expect(cancelled).toBe(true);
  });

  it("drops undelivered events older than 30 days instead of growing forever", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(100));
    await download(h, u);
    expect(await h.gw.store.pendingEvents(10)).toHaveLength(1);
    h.clock.advance(29 * DAY);
    await h.gw.store.purge(h.clock.now());
    expect(await h.gw.store.pendingEvents(10)).toHaveLength(1);
    h.clock.advance(2 * DAY);
    await h.gw.store.purge(h.clock.now());
    expect(await h.gw.store.pendingEvents(10)).toHaveLength(0);
  });
});

describe("watch verifier and instance id", () => {
  it("carries the blob's watch verifier (a hash) and the gateway id, so the relay can tell an owner's watch from a stranger's", async () => {
    const rec = recorder();
    const h = mk({ overrides: { relayFetch: rec.fetch }, env: { GATEWAY_ID: "gw-eu-1" } });
    const watch = token();
    const t = token();
    const del = token();
    const data = bytes(100);
    const init = await h.call("POST", "/v1/uploads", {
      body: {
        blobs: [
          {
            role: "body",
            size: data.length,
            fetchVerifiers: [{ kind: "link", id: "k", h: t.h }],
            deleteVerifier: del.h,
            watchVerifier: watch.h,
          },
        ],
      },
    });
    const b = init.json.blobs[0];
    await h.send(b.partUrls[0], data);
    await h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
      bearer: init.json.uploadCap,
      body: { blobs: [{ blobId: b.blobId }] },
    });
    await h.call("POST", `/v1/blobs/${b.blobId}/token`, { body: { kind: "link", token: t.token } });
    await h.gw.deliver();
    const body = JSON.parse((rec.seen[0] as Seen).body);
    expect(body.gatewayId).toBe("gw-eu-1");
    expect(body.events[0].watch).toBe(watch.h);
    expect(JSON.stringify(body)).not.toContain(watch.token); // only the hash ever leaves
  });

  it("rejects a malformed watch verifier and an invalid gateway id", async () => {
    const h = mk();
    const bad = await h.call("POST", "/v1/uploads", {
      body: {
        blobs: [{ role: "body", size: 10, deleteVerifier: "a".repeat(64), watchVerifier: "xyz" }],
      },
    });
    expect(bad.status).toBe(400);
    expect(() => parseConfig({ LIRO_PROFILE: "dev", GATEWAY_ID: "bad id!" })).toThrow(/GATEWAY_ID/);
  });
});
