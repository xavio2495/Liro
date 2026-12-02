import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { hashToken, hmacHex, ManualClock } from "@liro/service-kit";
import { afterEach, describe, expect, it } from "vitest";
import { AuditLog, GENESIS } from "../src/audit.js";
import { runCommand } from "../src/commands.js";
import { parseRelayConfig } from "../src/config.js";
import { MemoryMailer } from "../src/mail.js";
import { createRelay } from "../src/relay.js";
import { RelayStore } from "../src/store.js";
import { restore, takedown } from "../src/takedown.js";

const T0 = 1_800_000_000; // 2027-01-15 in UTC
const APP = "https://app.example.eu";
const SECRET = "w".repeat(40);
const ADMIN = "a".repeat(40);
const DOC = "d".repeat(64);
const WATCH = "w".repeat(43);
const BLOB = "abcdefghijklmnopqrstuvwxyz".slice(0, 26).replace(/[^a-z2-7]/g, "a");
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function mk(env: Record<string, string> = {}) {
  const config = parseRelayConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: APP,
    GATEWAY_WEBHOOK_SECRET: SECRET,
    GATEWAY_ADMIN_URL: "http://127.0.0.1:8791",
    GATEWAY_ADMIN_SECRET: ADMIN,
    ...env,
  });
  const clock = new ManualClock(T0);
  const mailer = new MemoryMailer();
  const store = new RelayStore(":memory:");
  const r = createRelay(config, {
    clock,
    mailer,
    store,
    peerAddress: (c) => c.req.header("x-test-peer") ?? "198.51.100.1",
  });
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
    return { status: res.status, json: t ? (JSON.parse(t) as any) : null };
  };
  return { r, config, clock, mailer, store, call };
}

/** A gateway that records what it is asked, and checks the signature the way the real one does. */
function gateway(o: { status?: number } = {}) {
  const asked: { url: string; body: Record<string, unknown>; signed: boolean }[] = [];
  const f = (async (url: string, init: RequestInit) => {
    const ts = (init.headers as Record<string, string>)["x-liro-timestamp"] as string;
    const sig = (init.headers as Record<string, string>)["x-liro-signature"];
    asked.push({
      url,
      body: JSON.parse(String(init.body)),
      signed: sig === hmacHex(ADMIN, `${ts}.${init.body}`),
    });
    return new Response(JSON.stringify({ blobs: 2, docs: 1 }), { status: o.status ?? 200 });
  }) as unknown as typeof fetch;
  return { f, asked };
}

describe("the audit log", () => {
  it("chains each line to the one before, and says where it breaks", () => {
    const store = new RelayStore(":memory:");
    const log = new AuditLog(store);
    const a = log.append({ at: T0, action: "withdraw", docId: DOC, kind: "spam", operator: "ops" });
    const b = log.append({
      at: T0 + 5,
      action: "restore",
      docId: DOC,
      kind: "spam",
      operator: "ops",
    });
    expect(a.prev).toBe(GENESIS);
    expect(b.prev).toBe(a.hash);
    expect(log.verify()).toEqual({ ok: true, entries: 2, head: b.hash });
  });

  it("refuses an UPDATE or a DELETE of a line, and a changed line (the trigger removed) is found by the chain", () => {
    const dir = mkdtempSync(join(tmpdir(), "liro-audit-"));
    dirs.push(dir);
    const path = join(dir, "relay.sqlite");
    const store = new RelayStore(path);
    const log = new AuditLog(store);
    for (let i = 0; i < 3; i++)
      log.append({ at: T0 + i, action: "withdraw", docId: DOC, kind: "spam", operator: "ops" });
    const raw = new DatabaseSync(path);
    expect(() => raw.exec("UPDATE audit SET kind = 'other' WHERE seq = 2")).toThrow(/append-only/);
    expect(() => raw.exec("DELETE FROM audit WHERE seq = 2")).toThrow(/append-only/);
    // an operator with the file can remove the triggers; the hashes still give them away
    raw.exec("DROP TRIGGER audit_no_update");
    raw.exec("UPDATE audit SET kind = 'other' WHERE seq = 2");
    expect(log.verify()).toEqual({ ok: false, brokenAt: 2 });
    raw.exec("DROP TRIGGER audit_no_delete");
    raw.exec("UPDATE audit SET kind = 'spam' WHERE seq = 2");
    raw.exec("DELETE FROM audit WHERE seq = 2");
    expect(log.verify().ok).toBe(false); // a removed line breaks the one after it
    raw.close();
    store.close();
  });

  it("refuses lines that are not plain text, and counts a UTC month", () => {
    const store = new RelayStore(":memory:");
    const log = new AuditLog(store);
    expect(() =>
      log.append({ at: T0, action: "withdraw", docId: DOC, kind: "spam", operator: "a|b\nc" }),
    ).toThrow();
    expect(() =>
      log.append({ at: T0, action: "withdraw", docId: "xyz", kind: "spam", operator: "ops" }),
    ).toThrow();
    log.append({ at: T0, action: "withdraw", docId: DOC, kind: "spam", operator: "ops" });
    log.append({
      at: T0 + 1,
      action: "withdraw",
      docId: "e".repeat(64),
      kind: "phishing",
      operator: "ops",
    });
    log.append({ at: T0 + 2, action: "restore", docId: DOC, kind: "spam", operator: "ops" });
    log.append({
      at: T0 + 40 * 86_400,
      action: "withdraw",
      docId: DOC,
      kind: "illegal",
      operator: "ops",
    });
    const t = log.transparency("2027-01");
    expect(t).toMatchObject({
      month: "2027-01",
      withdrawn: 2,
      restored: 1,
      byKind: { spam: 1, phishing: 1 },
      entries: 4,
    });
    expect(log.transparency("2027-02")).toMatchObject({ withdrawn: 1, byKind: { illegal: 1 } });
    expect(() => log.transparency("2027-13")).toThrow();
  });
});

describe("taking a document down", () => {
  it("blocks it at the relay, writes the audit line first, then asks the gateway with a signed request", async () => {
    const h = mk();
    const g = gateway();
    const res = await takedown(
      { config: h.config, store: h.store, now: () => T0, operator: "ops", fetchImpl: g.f },
      DOC,
      "phishing",
    );
    expect(res.gateway).toEqual({ blobs: 2, docs: 1 });
    expect(g.asked).toHaveLength(1);
    expect(g.asked[0]).toMatchObject({
      url: "http://127.0.0.1:8791/v1/admin/takedown",
      signed: true,
      body: { docId: DOC, action: "withdraw", kind: "phishing" },
    });
    expect(h.store.isBlocked(DOC)).toBe(true);
    expect(new AuditLog(h.store).verify()).toMatchObject({ ok: true, entries: 1 });
  });

  it("keeps the block and the audit line when the gateway cannot be asked, and says to run it again", async () => {
    const h = mk();
    const g = gateway({ status: 503 });
    const res = await takedown(
      { config: h.config, store: h.store, now: () => T0, operator: "ops", fetchImpl: g.f },
      DOC,
      "spam",
    );
    expect(res.gateway).toMatchObject({ error: expect.stringContaining("503") });
    expect(h.store.isBlocked(DOC)).toBe(true);
    expect(new AuditLog(h.store).verify()).toMatchObject({ entries: 1 });
  });

  it("restores: the audit line, the gateway, and only then the relay mails for it again", async () => {
    const h = mk();
    await takedown(
      { config: h.config, store: h.store, now: () => T0, operator: "ops", fetchImpl: gateway().f },
      DOC,
      "spam",
    );
    const down = gateway({ status: 500 });
    const failed = await restore(
      { config: h.config, store: h.store, now: () => T0 + 10, operator: "ops", fetchImpl: down.f },
      DOC,
    );
    expect(failed.gateway).toMatchObject({ error: expect.any(String) });
    expect(h.store.isBlocked(DOC)).toBe(true); // not put back while the gateway still holds it
    const ok = await restore(
      {
        config: h.config,
        store: h.store,
        now: () => T0 + 20,
        operator: "ops",
        fetchImpl: gateway().f,
      },
      DOC,
    );
    expect(ok.gateway).toEqual({ blobs: 2, docs: 1 });
    expect(h.store.isBlocked(DOC)).toBe(false);
    expect(new AuditLog(h.store).transparency("2027-01")).toMatchObject({
      withdrawn: 1,
      restored: 2,
    });
  });

  it("refuses without the gateway's address and secret, and a kind that is not one of ours", async () => {
    const bare = mk({ GATEWAY_ADMIN_URL: "", GATEWAY_ADMIN_SECRET: "" });
    const res = await takedown(
      { config: bare.config, store: bare.store, now: () => T0, operator: "ops" },
      DOC,
      "spam",
    );
    expect(res.gateway).toMatchObject({ error: expect.stringContaining("not set") });
    await expect(
      takedown(
        { config: bare.config, store: bare.store, now: () => T0, operator: "ops" },
        DOC,
        "because",
      ),
    ).rejects.toThrow();
    expect(() =>
      parseRelayConfig({
        LIRO_PROFILE: "dev",
        ALLOWED_ORIGINS: APP,
        GATEWAY_ADMIN_URL: "http://127.0.0.1:8791",
      }),
    ).toThrow(/go together/);
    expect(() =>
      parseRelayConfig({
        LIRO_PROFILE: "dev",
        ALLOWED_ORIGINS: APP,
        GATEWAY_ADMIN_URL: "http://127.0.0.1:8791",
        GATEWAY_ADMIN_SECRET: "short",
      }),
    ).toThrow(/32/);
    expect(() =>
      parseRelayConfig({
        LIRO_PROFILE: "production",
        RELAY_SECRET: "x".repeat(40),
        ALLOWED_ORIGINS: APP,
        ALLOW_FILE_MAILER: "true",
        GATEWAY_ADMIN_URL: "http://gw.example.eu:8791",
        GATEWAY_ADMIN_SECRET: ADMIN,
      }),
    ).toThrow(/https/);
  });

  it("a blocked document is not mailed out again", async () => {
    const h = mk();
    h.store.blockDoc(DOC, "spam", T0);
    await h.call("POST", "/v1/senders/verify", { email: "alice@example.org" });
    const code = /(\d{6})/.exec(h.mailer.sent.at(-1)?.text ?? "")?.[1];
    const conf = await h.call("POST", "/v1/senders/confirm", { email: "alice@example.org", code });
    const res = await h.call(
      "POST",
      "/v1/transfers/notify",
      { mode: "password", linkUrl: `${APP}/d/${DOC}`, recipients: ["bob@example.org"] },
      { authorization: `Bearer ${conf.json.senderToken}` },
    );
    expect(res.status).toBe(400);
    expect(h.mailer.sent.filter((m) => m.to === "bob@example.org")).toHaveLength(0);
  });
});

describe("the sender is told", () => {
  async function watched(h: ReturnType<typeof mk>) {
    await h.call("POST", "/v1/senders/verify", { email: "alice@example.org" });
    const code = /(\d{6})/.exec(h.mailer.sent.at(-1)?.text ?? "")?.[1];
    const conf = await h.call("POST", "/v1/senders/confirm", { email: "alice@example.org", code });
    expect(
      (
        await h.call(
          "POST",
          "/v1/watch",
          { blobId: BLOB, watchToken: WATCH, events: ["download"] },
          { authorization: `Bearer ${conf.json.senderToken}` },
        )
      ).status,
    ).toBe(204);
  }
  const event = (
    h: ReturnType<typeof mk>,
    seq: number,
    kind: string,
    detail?: string,
    over: object = {},
  ) => {
    const body = JSON.stringify({
      gatewayId: "gw-1",
      events: [
        {
          seq,
          kind,
          blobId: BLOB,
          at: T0,
          watch: hashToken(WATCH),
          ...(detail ? { detail } : {}),
          ...over,
        },
      ],
    });
    return h.r.app.fetch(
      new Request("http://relay.test/v1/internal/events", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-liro-timestamp": String(T0),
          "x-liro-signature": hmacHex(SECRET, `${T0}.${body}`),
        },
        body,
      }),
    );
  };

  it("mails the kind of report, never who reported, once however many files were switched; and again on restore", async () => {
    const h = mk();
    await watched(h);
    expect((await event(h, 1, "withdrawn", "phishing")).status).toBe(200);
    expect((await event(h, 2, "withdrawn", "phishing")).status).toBe(200); // a second file of the same document
    const before = h.mailer.sent.length;
    expect((await h.r.service.flush()).sent).toBe(1);
    const m = h.mailer.sent.slice(before);
    expect(m).toHaveLength(1);
    expect(m[0]?.to).toBe("alice@example.org");
    expect(m[0]?.text).toContain("reported as phishing");
    expect(m[0]?.text).toContain("cannot be removed"); // the on-chain record
    expect(m[0]?.text).toContain("cannot read your files");
    await event(h, 3, "restored", "phishing");
    await h.r.service.flush();
    expect(h.mailer.sent.at(-1)?.subject).toBe("A file you shared is available again");
  });

  it("takes only a plain kind, and a notice with a watch token that is not the sender's reaches nobody", async () => {
    const h = mk();
    await watched(h);
    expect((await event(h, 1, "withdrawn", "free text from somewhere")).status).toBe(400);
    expect((await event(h, 2, "withdrawn", "spam", { watch: "0".repeat(64) })).status).toBe(200);
    expect((await h.r.service.flush()).sent).toBe(0);
  });
});

describe("an abuse report", () => {
  it("is a document id and a kind, answers the same for any document, and only counts", async () => {
    const h = mk();
    expect((await h.call("POST", "/v1/abuse", { docId: DOC, kind: "phishing" })).status).toBe(202);
    expect(
      (await h.call("POST", "/v1/abuse", { docId: "e".repeat(64), kind: "spam" })).status,
    ).toBe(202);
    for (const bad of [
      { docId: DOC, kind: "phishing", note: "free text" },
      { docId: DOC, kind: "rude" },
      { docId: "XYZ", kind: "spam" },
      { kind: "spam" },
      [],
    ])
      expect((await h.call("POST", "/v1/abuse", bad)).status, JSON.stringify(bad)).toBe(400);
    expect(h.store.topReported(0, 10)).toEqual(
      expect.arrayContaining([{ docId: DOC, kind: "phishing", n: 1 }]),
    );
    expect(h.store.isBlocked(DOC)).toBe(false); // a number of reports takes nothing down
  });

  it("is limited per client, and a flood of one client does not stop another", async () => {
    const h = mk();
    for (let i = 0; i < 5; i++)
      expect((await h.call("POST", "/v1/abuse", { docId: DOC, kind: "spam" })).status).toBe(202);
    expect((await h.call("POST", "/v1/abuse", { docId: DOC, kind: "spam" })).status).toBe(429);
    expect(
      (
        await h.call(
          "POST",
          "/v1/abuse",
          { docId: DOC, kind: "spam" },
          { "x-test-peer": "203.0.113.77" },
        )
      ).status,
    ).toBe(202);
  });
});

describe("the operator's commands", () => {
  const env = (dir: string) => ({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: APP,
    DATA_DIR: dir,
    GATEWAY_ADMIN_URL: "http://127.0.0.1:8791",
    GATEWAY_ADMIN_SECRET: ADMIN,
    LIRO_OPERATOR: "ops",
  });
  const lines = async (fn: () => Promise<number>) => {
    const out: string[] = [];
    const orig = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((s: string) => (
      out.push(String(s)), true
    )) as typeof process.stdout.write;
    try {
      return { code: await fn(), text: out.join("") };
    } finally {
      process.stdout.write = orig;
    }
  };

  it("takes a document down, shows the reports and the log, and says what is wrong when it is", async () => {
    const dir = mkdtempSync(join(tmpdir(), "liro-cmd-"));
    dirs.push(dir);
    const g = gateway();
    const a = await lines(() =>
      runCommand(["takedown", DOC, "spam"], env(dir), { fetchImpl: g.f, now: () => T0 }),
    );
    expect(a.code).toBe(0);
    expect(a.text).toMatch(/audit line [0-9a-f]{64}/);
    expect(a.text).toContain("2 file(s)");
    expect((await lines(() => runCommand(["audit-verify"], env(dir)))).text).toContain(
      "ok: 1 entries",
    );
    const t = await lines(() =>
      runCommand(["transparency", "2027-01"], env(dir), { now: () => T0 }),
    );
    expect(JSON.parse(t.text)).toMatchObject({ withdrawn: 1, byKind: { spam: 1 } });
    expect((await lines(() => runCommand(["takedown", "nope", "spam"], env(dir)))).code).toBe(2);
    expect((await lines(() => runCommand(["takedown", DOC], env(dir)))).code).toBe(2);
    const failing = gateway({ status: 503 });
    const f = await lines(() =>
      runCommand(["restore", DOC], env(dir), { fetchImpl: failing.f, now: () => T0 + 5 }),
    );
    expect(f.code).toBe(1);
    expect(f.text).toContain("run the same command again");
  });
});
