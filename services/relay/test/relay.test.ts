import { hashToken, hmacHex, ManualClock } from "@liro/service-kit";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseRelayConfig } from "../src/config.js";
import { MemoryMailer } from "../src/mail.js";
import { createRelay } from "../src/relay.js";
import type { DocLookup } from "../src/service.js";
import { canonicalMailbox } from "../src/service.js";
import { RelayStore } from "../src/store.js";

const T0 = 1_800_000_000;
const APP = "https://app.example.eu";
const SECRET = "w".repeat(40);
const DOC = "d".repeat(64);
const WATCH = "w".repeat(43); // a 32-byte watch token, base64url
const WATCH_H = hashToken(WATCH) as string;
const BLOB = "abcdefghijklmnopqrstuvwxyz".slice(0, 26).replace(/[^a-z2-7]/g, "a");
const live: (() => void)[] = [];
afterEach(() => {
  for (const f of live.splice(0)) f();
});

function mk(env: Record<string, string> = {}, o: { anchored?: boolean } = {}) {
  const config = parseRelayConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: APP,
    GATEWAY_WEBHOOK_SECRET: SECRET,
    ...env,
  });
  const clock = new ManualClock(T0);
  const mailer = new MemoryMailer();
  const lookup: DocLookup = { isAnchored: async () => o.anchored ?? true };
  const store = new RelayStore(":memory:");
  const r = createRelay(config, {
    clock,
    mailer,
    store,
    lookup,
    peerAddress: (c) => c.req.header("x-test-peer") ?? "198.51.100.1",
  });
  live.push(() => store.close());
  const call = async (
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
  ) => {
    const res = await r.app.fetch(
      new Request(`http://relay.test${path}`, {
        method,
        headers: {
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
    const t = await res.text();
    return { status: res.status, json: t ? (JSON.parse(t) as any) : null, headers: res.headers };
  };
  return { r, clock, mailer, call, store, config };
}

async function verified(
  h: ReturnType<typeof mk>,
  email = "alice@example.org",
  peer = "198.51.100.1",
) {
  await h.call("POST", "/v1/senders/verify", { email }, { "x-test-peer": peer });
  const code = /(\d{6})/.exec(h.mailer.sent.at(-1)?.text ?? "")?.[1] as string;
  const res = await h.call("POST", "/v1/senders/confirm", { email, code });
  return { token: res.json.senderToken as string, code, res };
}
const notify = (h: ReturnType<typeof mk>, token: string, body: object = {}) =>
  h.call(
    "POST",
    "/v1/transfers/notify",
    { mode: "password", linkUrl: `${APP}/d/${DOC}`, recipients: ["bob@example.org"], ...body },
    { authorization: `Bearer ${token}` },
  );
const sign = (body: string, ts: number, secret = SECRET) => ({
  "x-liro-timestamp": String(ts),
  "x-liro-signature": hmacHex(secret, `${ts}.${body}`),
  "content-type": "application/json",
});
const post = async (
  h: ReturnType<typeof mk>,
  events: object[],
  over: { ts?: number; secret?: string; gateway?: string } = {},
) => {
  const body = JSON.stringify({
    gatewayId: over.gateway ?? "gw-1",
    events: events.map((e) => ({ watch: WATCH_H, ...e })),
  });
  const res = await h.r.app.fetch(
    new Request("http://relay.test/v1/internal/events", {
      method: "POST",
      headers: sign(body, over.ts ?? T0, over.secret),
      body,
    }),
  );
  return { status: res.status, json: (await res.json()) as any };
};

describe("sender verification", () => {
  it("mails a 6-digit code, accepts it once, and answers with a sender token", async () => {
    const h = mk();
    const v = await verified(h);
    expect(v.res.status).toBe(200);
    expect(v.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(h.mailer.sent[0]).toMatchObject({
      to: "alice@example.org",
      subject: "Your Liro verification code",
    });
    const again = await h.call("POST", "/v1/senders/confirm", {
      email: "alice@example.org",
      code: v.code,
    });
    expect(again.status).toBe(400); // a code works once
  });

  it("never stores the code in the clear, and expires it", async () => {
    const h = mk();
    await h.call("POST", "/v1/senders/verify", { email: "alice@example.org" });
    const code = /(\d{6})/.exec(h.mailer.sent[0]?.text ?? "")?.[1] as string;
    const row = h.store.getCode((h.r.service as any).emailHash("alice@example.org"));
    expect(JSON.stringify(row)).not.toContain(code);
    h.clock.advance(601);
    expect(
      (await h.call("POST", "/v1/senders/confirm", { email: "alice@example.org", code })).status,
    ).toBe(400);
  });

  it("locks a code after 5 wrong tries, even for the right code afterwards", async () => {
    const h = mk();
    await h.call("POST", "/v1/senders/verify", { email: "alice@example.org" });
    const code = /(\d{6})/.exec(h.mailer.sent[0]?.text ?? "")?.[1] as string;
    const wrong = code === "000000" ? "111111" : "000000";
    for (let i = 0; i < 5; i++)
      expect(
        (await h.call("POST", "/v1/senders/confirm", { email: "alice@example.org", code: wrong }))
          .status,
      ).toBe(400);
    expect(
      (await h.call("POST", "/v1/senders/confirm", { email: "alice@example.org", code })).status,
    ).toBe(400);
  });

  it("rate limits per target address and per client independently (it mails anybody)", async () => {
    const h = mk({ CODES_PER_TARGET_PER_HOUR: "2", CODES_PER_CLIENT_PER_HOUR: "4" });
    const v = (email: string, peer = "203.0.113.1") =>
      h.call("POST", "/v1/senders/verify", { email }, { "x-test-peer": peer });
    expect((await v("victim@example.org", "203.0.113.1")).status).toBe(202);
    expect((await v("victim@example.org", "198.18.0.1")).status).toBe(202);
    const bomb = await v("victim@example.org", "192.0.2.50"); // a third client, same target: email bombing
    expect(bomb.status).toBe(429);
    expect(Number(bomb.headers.get("retry-after"))).toBeGreaterThan(0);
    expect((await v("a1@example.org")).status).toBe(202);
    expect((await v("a2@example.org")).status).toBe(202);
    expect((await v("a3@example.org")).status).toBe(202);
    expect((await v("a4@example.org")).status).toBe(429); // one client, many targets
    h.clock.advance(3601);
    expect((await v("victim@example.org")).status).toBe(202);
    expect(h.mailer.sent.filter((m) => m.to === "victim@example.org").length).toBe(3);
  });

  it("rejects malformed addresses and unknown fields", async () => {
    const h = mk();
    for (const email of [
      "",
      "no-at",
      "a@b",
      "a b@example.org",
      "a@example..org",
      '"x"@example.org',
      "a@exa<mple.org",
      `${"x".repeat(70)}@example.org`,
      5,
    ]) {
      expect((await h.call("POST", "/v1/senders/verify", { email })).status, String(email)).toBe(
        400,
      );
    }
    expect(
      (await h.call("POST", "/v1/senders/verify", { email: "a@example.org", extra: 1 })).status,
    ).toBe(400);
    expect(
      (await h.call("POST", "/v1/senders/confirm", { email: "a@example.org", code: "12345" }))
        .status,
    ).toBe(400);
    expect(
      (
        await h.call(
          "POST",
          "/v1/senders/verify",
          { email: "a@example.org" },
          { "content-type": "text/plain" },
        )
      ).status,
    ).toBe(415);
  });
});

describe("notify", () => {
  it("mails a password-link notice with a fixed template: the link, the sender as reply-to, and no key or password", async () => {
    const h = mk();
    const { token } = await verified(h);
    h.mailer.sent.length = 0;
    const r = await notify(h, token, {
      recipients: ["Bob@Example.org", "bob@example.org", "carol@example.org"],
    });
    expect(r.status).toBe(202);
    expect(r.json.accepted).toBe(2); // deduplicated, normalised
    const m = h.mailer.sent[0];
    expect(m).toMatchObject({
      to: "bob@example.org",
      replyTo: "alice@example.org",
      subject: "A file was shared with you on Liro",
    });
    expect(m?.text).toContain(`${APP}/d/${DOC}`);
    expect(m?.text).toContain("password");
    expect(m?.text).not.toMatch(/#|k=/);
  });

  it("accepts only https://<app>/d/<docId>: no fragment, query, path, foreign host, scheme or case games", async () => {
    const h = mk();
    const { token } = await verified(h);
    const bad = [
      `${APP}/d/${DOC}#k=SECRETKEY`,
      `${APP}/d/${DOC}?x=1`,
      `${APP}/d/${DOC}/`,
      `${APP}/d/${DOC}/extra`,
      `${APP}/d/${"D".repeat(64)}`,
      `${APP}/d/${DOC.slice(1)}`,
      `https://evil.example.org/d/${DOC}`,
      `http://app.example.eu/d/${DOC}`,
      `${APP}.evil.org/d/${DOC}`,
      `${APP}@evil.org/d/${DOC}`,
      `${APP}/other/${DOC}`,
      `javascript:alert(1)`,
      `${APP}/d/${DOC}\n`,
    ];
    for (const linkUrl of bad)
      expect((await notify(h, token, { linkUrl })).status, linkUrl).toBe(400);
    expect((await notify(h, token, {})).status).toBe(202);
  });

  it("refuses key links, a free-text note and any unknown field (nothing a sender types reaches the mail)", async () => {
    const h = mk();
    const { token } = await verified(h);
    expect((await notify(h, token, { mode: "key+password" })).status).toBe(400);
    expect((await notify(h, token, { mode: "key" })).status).toBe(400);
    expect((await notify(h, token, { note: "hello, here is the file" })).status).toBe(400);
    expect((await notify(h, token, { password: "hunter2" })).status).toBe(400);
    expect((await notify(h, token, { recipients: [] })).status).toBe(400);
    expect(
      (
        await notify(h, token, {
          recipients: Array.from({ length: 21 }, (_, i) => `u${i}@example.org`),
        })
      ).status,
    ).toBe(400);
  });

  it("needs a valid sender token", async () => {
    const h = mk();
    expect((await h.call("POST", "/v1/transfers/notify", {})).status).toBe(401);
    expect((await notify(h, "x".repeat(43))).status).toBe(401);
    const { token } = await verified(h);
    h.clock.advance(31 * 86_400);
    expect((await notify(h, token)).status).toBe(401); // expired
  });

  it("asks the gateway whether the document is recorded, and refuses a document it does not know", async () => {
    const h = mk(
      { GATEWAY_URL: "https://gw.example.eu", REQUIRE_ANCHORED_LINKS: "true" },
      { anchored: false },
    );
    const { token } = await verified(h);
    const r = await notify(h, token);
    expect(r.status).toBe(400);
    expect(r.json.error.message).toContain("not recorded");
    const ok = mk(
      { GATEWAY_URL: "https://gw.example.eu", REQUIRE_ANCHORED_LINKS: "true" },
      { anchored: true },
    );
    expect((await notify(ok, (await verified(ok)).token)).status).toBe(202);
  });

  it("limits recipients per sender per day, mails per recipient per day, and notifies per hour", async () => {
    const h = mk({
      RECIPIENTS_PER_SENDER_PER_DAY: "3",
      MAILS_PER_RECIPIENT_PER_DAY: "1",
      NOTIFIES_PER_SENDER_PER_HOUR: "2",
    });
    const { token } = await verified(h);
    expect(
      (await notify(h, token, { recipients: ["a@example.org", "b@example.org"] })).status,
    ).toBe(202);
    const again = await notify(h, token, { recipients: ["a@example.org"] }); // a@ already got one today
    expect(again.status).toBe(429);
    expect((await notify(h, token, { recipients: ["c@example.org"] })).status).toBe(202);
    expect((await notify(h, token, { recipients: ["d@example.org"] })).status).toBe(429); // 2 notifies per hour
    h.clock.advance(3601);
    expect((await notify(h, token, { recipients: ["e@example.org"] })).status).toBe(429); // recipients per day: 3 used
    h.clock.advance(86_400);
    expect((await notify(h, token, { recipients: ["a@example.org"] })).status).toBe(202);
  });

  it("reports mail trouble instead of pretending it was sent", async () => {
    const h = mk();
    const { token } = await verified(h);
    h.mailer.failNext = true;
    const partial = await notify(h, token, { recipients: ["a@example.org", "b@example.org"] });
    expect(partial.status).toBe(202);
    expect(partial.json.accepted).toBe(1);
    const dead = mk();
    const t2 = (await verified(dead)).token;
    const origSend = dead.mailer.send.bind(dead.mailer);
    dead.mailer.send = async () => {
      throw new Error("down");
    };
    expect((await notify(dead, t2)).status).toBe(503);
    void origSend;
  });
});

describe("gateway events", () => {
  async function watching(h: ReturnType<typeof mk>) {
    const { token } = await verified(h);
    expect(
      (
        await h.call(
          "POST",
          "/v1/watch",
          { blobId: BLOB, watchToken: WATCH, events: ["download", "expiring"] },
          { authorization: `Bearer ${token}` },
        )
      ).status,
    ).toBe(204);
    h.mailer.sent.length = 0;
    return token;
  }

  it("accepts only events signed by the gateway, within the time window", async () => {
    const h = mk();
    const ev = [{ seq: 1, kind: "download", blobId: BLOB, at: T0 }];
    expect((await post(h, ev, { secret: "x".repeat(40) })).status).toBe(401);
    expect((await post(h, ev, { ts: T0 - 301 })).status).toBe(401);
    expect((await post(h, ev, { ts: T0 + 301 })).status).toBe(401);
    expect((await post(h, ev)).status).toBe(200);
    const noSecret = mk({ GATEWAY_WEBHOOK_SECRET: "" });
    expect((await post(noSecret, ev)).status).toBe(404);
  });

  it("turns downloads into one mail per interval with a count, and dedupes redelivery by sequence number", async () => {
    const h = mk();
    await watching(h);
    const ev = [1, 2, 3].map((seq) => ({ seq, kind: "download", blobId: BLOB, at: T0 }));
    expect((await post(h, ev)).json.accepted).toBe(3);
    expect((await post(h, ev)).json.accepted).toBe(0); // at-least-once delivery: seen before
    expect((await h.r.service.flush()).sent).toBe(1);
    expect(h.mailer.sent).toHaveLength(1);
    expect(h.mailer.sent[0]).toMatchObject({
      to: "alice@example.org",
      subject: "A file you shared was opened 3 times",
    });
    expect(h.mailer.sent[0]?.text).not.toContain(BLOB); // nothing identifying the file or the downloader
    await post(h, [{ seq: 4, kind: "download", blobId: BLOB, at: T0 }]);
    expect((await h.r.service.flush()).sent).toBe(0); // inside the 10-minute interval
    h.clock.advance(601);
    expect((await h.r.service.flush()).sent).toBe(1);
    expect(h.mailer.sent[1]?.subject).toBe("A file you shared was opened");
  });

  it("mails an expiry reminder once per event, and ignores events nobody watches or kinds it does not mail", async () => {
    const h = mk();
    await watching(h);
    await post(h, [
      { seq: 1, kind: "expiring", blobId: BLOB, at: T0 },
      { seq: 2, kind: "expired", blobId: BLOB, at: T0 },
      { seq: 3, kind: "download", blobId: "b".repeat(26), at: T0 }, // not watched
    ]);
    expect((await h.r.service.flush()).sent).toBe(1);
    expect(h.mailer.sent[0]?.subject).toContain("expires in 2 days");
  });

  it("keeps a notice when the mail transport fails and sends it on the next pass", async () => {
    const h = mk();
    await watching(h);
    await post(h, [{ seq: 1, kind: "expiring", blobId: BLOB, at: T0 }]);
    h.mailer.failNext = true;
    expect((await h.r.service.flush()).sent).toBe(0);
    expect((await h.r.service.flush()).sent).toBe(1);
  });

  it("only watches for the sender who asked, and refuses a bad watch", async () => {
    const h = mk();
    const { token } = await verified(h);
    const auth = { authorization: `Bearer ${token}` };
    expect(
      (
        await h.call(
          "POST",
          "/v1/watch",
          { blobId: "bad", watchToken: WATCH, events: ["download"] },
          auth,
        )
      ).status,
    ).toBe(400);
    expect(
      (
        await h.call(
          "POST",
          "/v1/watch",
          { blobId: BLOB, watchToken: WATCH, events: ["nonsense"] },
          auth,
        )
      ).status,
    ).toBe(400);
    expect((await h.call("POST", "/v1/watch", { blobId: BLOB, events: ["download"] })).status).toBe(
      401,
    );
  });
});

describe("configuration", () => {
  const prod = {
    LIRO_PROFILE: "production",
    ALLOWED_ORIGINS: APP,
    RELAY_SECRET: "s".repeat(40),
    GATEWAY_URL: "https://gw.example.eu",
    ALLOW_FILE_MAILER: "true",
    DIRECTORY_EMAIL_SALT: "salt-for-this-deployment",
  };
  it("fails closed in production", () => {
    expect(() => parseRelayConfig({ ...prod, RELAY_SECRET: "" })).toThrow(/RELAY_SECRET/);
    expect(() => parseRelayConfig({ ...prod, DIRECTORY_EMAIL_SALT: "" })).toThrow(
      /DIRECTORY_EMAIL_SALT/,
    );
    expect(() => parseRelayConfig({ ...prod, ALLOW_FILE_MAILER: "" })).toThrow(/ALLOW_FILE_MAILER/);
    expect(() => parseRelayConfig({ ...prod, ALLOWED_ORIGINS: "http://app.example.eu" })).toThrow(
      /https/,
    );
    expect(() => parseRelayConfig({ ...prod, GATEWAY_URL: "" })).toThrow(/GATEWAY_URL/);
    expect(() => parseRelayConfig({ ...prod, GATEWAY_WEBHOOK_SECRET: "short" })).toThrow(/32/);
    expect(() => parseRelayConfig({ ...prod, MAIL_TRANSPORT: "smtp" })).toThrow(/MAIL_TRANSPORT/);
    expect(() => parseRelayConfig({ LIRO_PROFILE: "dev" })).toThrow(/ALLOWED_ORIGINS/);
    expect(parseRelayConfig(prod).requireAnchoredLinks).toBe(true);
    expect(
      parseRelayConfig({ LIRO_PROFILE: "dev", ALLOWED_ORIGINS: APP }).requireAnchoredLinks,
    ).toBe(false);
  });
});

describe("review fixes (dev-tester, 9712f03)", () => {
  async function watcher(h: ReturnType<typeof mk>, email: string, watchToken: string) {
    const { token } = await verified(h, email);
    const r = await h.call(
      "POST",
      "/v1/watch",
      { blobId: BLOB, watchToken, events: ["download"] },
      { authorization: `Bearer ${token}` },
    );
    expect(r.status).toBe(204);
  }

  it("notifies only the sender who holds the blob's own watch token, not a stranger who knows the public blob id", async () => {
    const h = mk();
    await watcher(h, "owner@example.org", WATCH);
    await watcher(h, "stranger@example.org", "x".repeat(43)); // a made-up watch token for the same blob id
    h.mailer.sent.length = 0;
    await post(h, [{ seq: 1, kind: "download", blobId: BLOB, at: T0 }]);
    await h.r.service.flush();
    expect(h.mailer.sent.map((m) => m.to)).toEqual(["owner@example.org"]);
  });

  it("sends nothing for a blob that has no watch verifier", async () => {
    const h = mk();
    await watcher(h, "owner@example.org", WATCH);
    h.mailer.sent.length = 0;
    await post(h, [{ seq: 1, kind: "download", blobId: BLOB, at: T0, watch: null }]);
    expect((await h.r.service.flush()).sent).toBe(0);
  });

  it("deduplicates per gateway: a second gateway restarting at sequence 1 is not dropped", async () => {
    const h = mk();
    await watcher(h, "owner@example.org", WATCH);
    expect(
      (await post(h, [{ seq: 1, kind: "download", blobId: BLOB, at: T0 }], { gateway: "gw-a" }))
        .json.accepted,
    ).toBe(1);
    expect(
      (await post(h, [{ seq: 1, kind: "download", blobId: BLOB, at: T0 }], { gateway: "gw-a" }))
        .json.accepted,
    ).toBe(0);
    expect(
      (await post(h, [{ seq: 1, kind: "download", blobId: BLOB, at: T0 }], { gateway: "gw-b" }))
        .json.accepted,
    ).toBe(1);
  });

  it("counts plus-tags, dots and the googlemail alias as one mailbox for the per-recipient limit", async () => {
    const h = mk({ MAILS_PER_RECIPIENT_PER_DAY: "1", RECIPIENTS_PER_SENDER_PER_DAY: "50" });
    const { token } = await verified(h);
    expect((await notify(h, token, { recipients: ["bob+1@gmail.com"] })).status).toBe(202);
    for (const r of ["bob+2@gmail.com", "b.o.b@gmail.com", "bob@googlemail.com", "BOB@gmail.com"]) {
      expect((await notify(h, token, { recipients: [r] })).status, r).toBe(429);
    }
    expect((await notify(h, token, { recipients: ["bob@example.org"] })).status).toBe(202); // other domains keep their dots and tags apart
    expect(h.mailer.sent.at(-1)?.to).toBe("bob@example.org");
    expect(canonicalMailbox("A.b+x@GoogleMail.com")).toBe("ab@gmail.com");
    expect(canonicalMailbox("a.b@example.org")).toBe("a.b@example.org");
  });

  it("refuses a percent sign in an address (source routing on old mail servers)", async () => {
    const h = mk();
    expect(
      (await h.call("POST", "/v1/senders/verify", { email: "user%host@example.org" })).status,
    ).toBe(400);
  });

  it("caps verification codes per address per day, whoever asks", async () => {
    const h = mk({
      CODES_PER_TARGET_PER_HOUR: "100",
      CODES_PER_CLIENT_PER_HOUR: "1000",
      CODES_PER_TARGET_PER_DAY: "2",
    });
    const ask = (peer: string) =>
      h.call(
        "POST",
        "/v1/senders/verify",
        { email: "victim@example.org" },
        { "x-test-peer": peer },
      );
    expect((await ask("203.0.113.1")).status).toBe(202);
    expect((await ask("198.18.0.1")).status).toBe(202);
    expect((await ask("192.0.2.9")).status).toBe(429);
    h.clock.advance(86_401);
    expect((await ask("192.0.2.9")).status).toBe(202);
  });
});

describe("/readyz", () => {
  it("answers 204 while the store answers and 503 when it does not, with /healthz unchanged", async () => {
    const h = mk();
    expect((await h.call("GET", "/readyz")).status).toBe(204);
    vi.spyOn(h.store, "ping").mockImplementation(() => {
      throw new Error("database is not open");
    });
    expect((await h.call("GET", "/readyz")).status).toBe(503);
    expect((await h.call("GET", "/healthz")).status).toBe(204);
  });
});
