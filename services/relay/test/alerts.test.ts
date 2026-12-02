import { hmacHex, ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { parseRelayConfig } from "../src/config.js";
import { MemoryMailer } from "../src/mail.js";
import { createRelay } from "../src/relay.js";
import { RelayStore } from "../src/store.js";

const T0 = 1_800_000_000;
const SECRET = "a".repeat(40);
const alert = {
  kind: "paused",
  severity: "critical",
  message: "Room 0xabcdef12…: the room was paused.",
  roomId: "ab".repeat(32),
  block: 77,
};

function mk(env: Record<string, string> = {}) {
  const config = parseRelayConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: "https://app.example.eu",
    ALERT_WEBHOOK_SECRET: SECRET,
    ALERT_MAIL_TO: "ops@example.eu, oncall@example.eu",
    ...env,
  });
  const clock = new ManualClock(T0);
  const mailer = new MemoryMailer();
  const store = new RelayStore(":memory:");
  const r = createRelay(config, { clock, mailer, store, peerAddress: () => "198.51.100.1" });
  const post = async (
    body: unknown,
    o: { ts?: number; secret?: string; raw?: string; sig?: string } = {},
  ) => {
    const raw = o.raw ?? JSON.stringify(body);
    const ts = String(o.ts ?? clock.now());
    const res = await r.app.fetch(
      new Request("http://relay.test/v1/internal/alerts", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-liro-timestamp": ts,
          "x-liro-signature": o.sig ?? hmacHex(o.secret ?? SECRET, `${ts}.${raw}`),
        },
        body: raw,
      }),
    );
    const t = await res.text();
    return { status: res.status, json: t ? JSON.parse(t) : null };
  };
  return { clock, mailer, post, store };
}

describe("operator alerts", () => {
  it("mails a signed alert to every operator address", async () => {
    const h = mk();
    const r = await h.post(alert);
    expect(r.status).toBe(202);
    expect(r.json).toEqual({ mailed: 2 });
    expect(h.mailer.sent.map((m) => m.to)).toEqual(["ops@example.eu", "oncall@example.eu"]);
    const m = h.mailer.sent[0];
    expect(m?.subject).toBe("[Liro critical] paused");
    expect(m?.text).toContain("the room was paused");
    expect(m?.text).toContain(`Room: ${alert.roomId}`);
    expect(m?.text).toContain("Block: 77");
    h.store.close();
  });

  it("refuses a wrong signature, a stale timestamp and a repeat", async () => {
    const h = mk();
    expect((await h.post(alert, { secret: "b".repeat(40) })).status).toBe(401);
    expect((await h.post(alert, { ts: T0 - 4000 })).status).toBe(401);
    expect((await h.post(alert, { sig: "0".repeat(64) })).status).toBe(401);
    const raw = JSON.stringify(alert);
    const sig = hmacHex(SECRET, `${T0}.${raw}`);
    expect((await h.post(alert, { raw, sig })).status).toBe(202);
    expect((await h.post(alert, { raw, sig })).status).toBe(409);
    expect(h.mailer.sent).toHaveLength(2);
    h.store.close();
  });

  it("refuses an alert that could put anything but one line of text in a mail", async () => {
    const h = mk();
    for (const bad of [
      { ...alert, message: "line one\nBcc: someone@example.org" },
      { ...alert, message: "" },
      { ...alert, message: "x".repeat(401) },
      { ...alert, kind: "Paused!" },
      { ...alert, severity: "urgent" },
      { ...alert, roomId: "xyz" },
      { ...alert, block: -1 },
      { ...alert, extra: 1 },
    ])
      expect((await h.post(bad)).status, JSON.stringify(bad).slice(0, 60)).toBe(400);
    expect(h.mailer.sent).toHaveLength(0);
    h.store.close();
  });

  it("limits the mails an hour, and says so when no mail could be sent", async () => {
    const h = mk({ ALERT_MAILS_PER_HOUR: "4" });
    expect((await h.post({ ...alert, block: 1 })).status).toBe(202);
    expect((await h.post({ ...alert, block: 2 })).status).toBe(202);
    expect((await h.post({ ...alert, block: 3 })).status).toBe(429);
    h.clock.advance(3700);
    h.mailer.failNext = true;
    expect((await h.post({ ...alert, block: 4 })).json.mailed).toBe(1); // one address still got it
    const dead = mk();
    const orig = dead.mailer.send.bind(dead.mailer);
    dead.mailer.send = async () => {
      throw new Error("down");
    };
    void orig;
    expect((await dead.post(alert)).status).toBe(503);
    h.store.close();
    dead.store.close();
  });

  it("is not served without a secret, and its configuration is checked", async () => {
    const off = mk({ ALERT_WEBHOOK_SECRET: "", ALERT_MAIL_TO: "" });
    expect((await off.post(alert)).status).toBe(404);
    off.store.close();
    const env = { LIRO_PROFILE: "dev", ALLOWED_ORIGINS: "https://app.example.eu" };
    expect(() => parseRelayConfig({ ...env, ALERT_WEBHOOK_SECRET: "short" })).toThrow(/32/);
    expect(() => parseRelayConfig({ ...env, ALERT_WEBHOOK_SECRET: SECRET })).toThrow(
      /ALERT_MAIL_TO/,
    );
    expect(() =>
      parseRelayConfig({ ...env, ALERT_WEBHOOK_SECRET: SECRET, ALERT_MAIL_TO: "not an address" }),
    ).toThrow(/not valid/);
  });
});
