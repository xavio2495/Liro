import { describe, expect, it } from "vitest";
import { hmacHex, ManualClock, RelayAlertSink } from "../src/index.js";

const SECRET = "s".repeat(40);
const alert = { kind: "paused", severity: "critical" as const, message: "Room ab: paused." };

describe("RelayAlertSink", () => {
  it("posts the alert signed over <timestamp>.<body> and refuses redirects", async () => {
    let seen: { url: string; init: RequestInit } | undefined;
    const sink = new RelayAlertSink("https://relay.example/v1/internal/alerts", SECRET, {
      clock: new ManualClock(1_800_000_000),
      fetchImpl: (async (url: string, init: RequestInit) => {
        seen = { url, init };
        return new Response(null, { status: 202 });
      }) as unknown as typeof fetch,
    });
    await sink.send(alert);
    const h = seen?.init.headers as Record<string, string>;
    expect(h["x-liro-timestamp"]).toBe("1800000000");
    expect(h["x-liro-signature"]).toBe(hmacHex(SECRET, `1800000000.${seen?.init.body}`));
    expect(JSON.parse(seen?.init.body as string)).toEqual(alert);
    expect(seen?.init.redirect).toBe("error");
  });

  it("throws when the relay refuses, so the caller tries again", async () => {
    const sink = new RelayAlertSink("https://relay.example/x", SECRET, {
      fetchImpl: (async () => new Response(null, { status: 401 })) as unknown as typeof fetch,
    });
    await expect(sink.send(alert)).rejects.toThrow(/401/);
  });

  it("is built only for https without credentials, with a long secret (http only when allowed)", () => {
    expect(() => new RelayAlertSink("http://relay.example/x", SECRET)).toThrow(/https/);
    expect(
      () => new RelayAlertSink("http://relay.example/x", SECRET, { allowHttp: true }),
    ).not.toThrow();
    expect(() => new RelayAlertSink("https://u:p@relay.example/x", SECRET)).toThrow(/credentials/);
    expect(() => new RelayAlertSink("https://relay.example/x", "short")).toThrow(/32/);
  });
});
