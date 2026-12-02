import { hmacHex, ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { parseRelayConfig } from "../src/config.js";
import { MemoryMailer } from "../src/mail.js";
import { createRelay } from "../src/relay.js";
import { RelayStore } from "../src/store.js";

// Probes of the operator alert endpoint (dev-tester): what an unauthenticated caller can make it do, what text can reach a
// mail, and whether the hour's mail budget can be spent by the unimportant.
const T0 = 1_800_000_000;
const SECRET = "a".repeat(40);
const base = {
  kind: "paused",
  severity: "critical",
  message: "Room 0xabcdef12…: the room was paused.",
};

function mk(env: Record<string, string> = {}) {
  const config = parseRelayConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: "https://app.example.eu",
    ALERT_WEBHOOK_SECRET: SECRET,
    ALERT_MAIL_TO: "ops@example.eu",
    ...env,
  });
  const clock = new ManualClock(T0);
  const mailer = new MemoryMailer();
  const store = new RelayStore(":memory:");
  const r = createRelay(config, { clock, mailer, store, peerAddress: () => "198.51.100.1" });
  const post = async (body: unknown, o: { sig?: string; ts?: number } = {}) => {
    const raw = typeof body === "string" ? body : JSON.stringify(body);
    const ts = String(o.ts ?? clock.now());
    const res = await r.app.fetch(
      new Request("http://relay.test/v1/internal/alerts", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-liro-timestamp": ts,
          "x-liro-signature": o.sig ?? hmacHex(SECRET, `${ts}.${raw}`),
        },
        body: raw,
      }),
    );
    await res.text();
    return res.status;
  };
  return { clock, mailer, post, store, r };
}

describe("signature and replay", () => {
  it("a signature in another letter case is not the signature, and does not slip past the replay record", async () => {
    const h = mk();
    const raw = JSON.stringify(base);
    const sig = hmacHex(SECRET, `${T0}.${raw}`);
    expect(await h.post(raw)).toBe(202);
    expect(await h.post(raw, { sig: sig.toUpperCase() })).toBe(401);
    expect(await h.post(raw)).toBe(409);
    expect(h.mailer.sent).toHaveLength(1);
    h.store.close();
  });

  it("a captured request replayed with a new timestamp header fails (the timestamp is inside the signature)", async () => {
    const h = mk();
    const raw = JSON.stringify(base);
    const sig = hmacHex(SECRET, `${T0}.${raw}`);
    expect(await h.post(raw)).toBe(202);
    h.clock.advance(5);
    expect(await h.post(raw, { sig, ts: T0 + 5 })).toBe(401);
    h.store.close();
  });

  it("a request one second outside the window, either way, is refused", async () => {
    const h = mk();
    const w = 300;
    expect(await h.post(base, { ts: T0 - w - 1 })).toBe(401);
    expect(await h.post(base, { ts: T0 + w + 1 })).toBe(401);
    h.store.close();
  });

  it("a signed alert that is refused for its content is not a replay record (it can be sent again corrected)", async () => {
    const h = mk();
    expect(await h.post({ ...base, message: "two\nlines" })).toBe(400);
    expect(await h.post(base)).toBe(202);
    h.store.close();
  });
});

describe("what can reach a mail", () => {
  it("no control character, no extra field and no unlisted kind or severity gets through", async () => {
    const h = mk();
    for (const body of [
      { ...base, kind: "paused\nBcc: x@y" },
      { ...base, kind: "Paused" },
      { ...base, severity: "urgent" },
      { ...base, message: "a\r\nBcc: x@y" },
      { ...base, message: "a‮b" }, // a right-to-left override
      { ...base, message: "a\u0085b" },
      { ...base, to: "x@y.z" },
      { ...base, roomId: "AB".repeat(32) },
      { ...base, seq: -1 },
      { ...base, block: 1.5 },
    ])
      expect(await h.post(body), JSON.stringify(body)).toBe(400);
    expect(h.mailer.sent).toHaveLength(0);
    h.store.close();
  });

  // ALR-2: U+2028 and U+2029 are line and paragraph separators (categories Zl, Zp). The check excludes control and format
  // characters only, so a message can still carry a line break that mail clients and terminals show as one.
  it.fails("a message with a line or paragraph separator is refused like any other line break", async () => {
    const h = mk();
    expect(await h.post({ ...base, message: "all is well Room 0x00: the admin changed" })).toBe(
      400,
    );
    expect(await h.post({ ...base, message: "all is well Room 0x00: the admin changed" })).toBe(
      400,
    );
    h.store.close();
  });
});

describe("what an unauthenticated caller can make it do", () => {
  // ALR-3: the signature is checked after the whole body has been read. The size limit is read from Content-Length, which a
  // chunked request does not send, and then from the text that is already in memory.
  it.fails("a large body without a length is cut off while it is read, before anything is checked", async () => {
    const h = mk();
    let pulled = 0;
    const chunk = new Uint8Array(64 * 1024).fill(0x61);
    const stream = new ReadableStream<Uint8Array>({
      pull(c) {
        if (pulled >= 64 * 1024 * 1024) return c.close();
        pulled += chunk.length;
        c.enqueue(chunk);
      },
    });
    const res = await h.r.app.fetch(
      new Request("http://relay.test/v1/internal/alerts", {
        method: "POST",
        headers: { "x-liro-timestamp": String(T0), "x-liro-signature": "00" },
        body: stream,
        // @ts-expect-error node's fetch needs this for a stream body
        duplex: "half",
      }),
    );
    expect([401, 413]).toContain(res.status);
    expect(pulled).toBeLessThan(1024 * 1024);
    h.store.close();
  });

  it("without a configured secret the endpoint does not exist", async () => {
    const config = parseRelayConfig({
      LIRO_PROFILE: "dev",
      ALLOWED_ORIGINS: "https://app.example.eu",
    });
    const r = createRelay(config, {
      clock: new ManualClock(T0),
      mailer: new MemoryMailer(),
      store: new RelayStore(":memory:"),
      peerAddress: () => "198.51.100.1",
    });
    const res = await r.app.fetch(
      new Request("http://relay.test/v1/internal/alerts", { method: "POST", body: "{}" }),
    );
    expect(res.status).toBe(404);
  });
});

describe("the hour's mail budget", () => {
  // ALR-4: every alert from every service shares one budget. Events in rooms anyone can create (the watcher's "all" mode)
  // can be made to raise info and warning alerts, and when the hour's mails are spent the ones that matter (the indexer
  // stopped, the contract is not the pinned one, the sponsor's budget ran out) get a 429 and no mail.
  it.fails("a critical alert is mailed even when the hour's budget was spent on lower severities", async () => {
    const h = mk({ ALERT_MAILS_PER_HOUR: "4" });
    for (let i = 0; i < 4; i++)
      expect(
        await h.post({ kind: "unpaused", severity: "info", message: `Room ${i}: unpaused.` }),
      ).toBe(202);
    expect(
      await h.post({
        kind: "contract_identity",
        severity: "critical",
        message: "The contract is not the pinned one.",
      }),
    ).toBe(202);
    h.store.close();
  });

  it("the limit itself holds, and an alert refused for it is not a replay record", async () => {
    const h = mk({ ALERT_MAILS_PER_HOUR: "1" });
    expect(await h.post({ kind: "a", severity: "info", message: "one" })).toBe(202);
    const second = { kind: "b", severity: "info", message: "two" };
    expect(await h.post(second)).toBe(429);
    h.clock.advance(3601);
    expect(await h.post(second, { ts: T0 + 3601 })).toBe(202);
    h.store.close();
  });
});
