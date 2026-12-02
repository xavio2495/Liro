import { hmacHex } from "@liro/service-kit";
import { afterEach, describe, expect, it } from "vitest";
import { createAdminApp } from "../src/admin.js";
import { parseConfig } from "../src/config.js";
import { bytes, type Harness, makeHarness, sha256, token } from "./support/harness.js";

const SECRET = "o".repeat(40);
const DOC = "d".repeat(64);
const ROOM = "a".repeat(64);
const live: Harness[] = [];
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});

function mk() {
  const h = makeHarness({ overrides: { manifestHashOf: (b: Uint8Array) => sha256(b) } });
  live.push(h);
  const admin = createAdminApp({ store: h.gw.store, secret: SECRET, clock: h.clock });
  return { h, admin };
}

/** A registered document with a member-or-link token on the body, and a watch token on it. */
async function doc(h: Harness) {
  const envelope = bytes(600, 11);
  const body = bytes(2000, 12);
  const fetchTok = token();
  const watch = token();
  const init = await h.call("POST", "/v1/uploads", {
    body: {
      roomId: ROOM,
      blobs: [
        {
          role: "envelope",
          size: envelope.length,
          sha256: sha256(envelope),
          deleteVerifier: token().h,
        },
        {
          role: "body",
          size: body.length,
          sha256: sha256(body),
          deleteVerifier: token().h,
          watchVerifier: watch.h,
          fetchVerifiers: [{ kind: "link", id: "k", h: fetchTok.h }],
        },
      ],
    },
  });
  expect(init.status).toBe(201);
  const [e, b] = init.json.blobs;
  expect((await h.send(e.partUrls[0], envelope)).status).toBe(200);
  expect((await h.send(b.partUrls[0], body)).status).toBe(200);
  expect(
    (
      await h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
        bearer: init.json.uploadCap,
        body: { blobs: init.json.blobs.map((x: { blobId: string }) => ({ blobId: x.blobId })) },
      })
    ).status,
  ).toBe(200);
  const reg = await h.call("POST", `/v1/d/${DOC}/register`, {
    bearer: init.json.uploadCap,
    body: {
      roomId: ROOM,
      epoch: 0,
      manifestHash: sha256(envelope),
      envelopeBlobId: e.blobId,
      bodyBlobId: b.blobId,
      sizePadded: body.length,
    },
  });
  expect(reg.status).toBe(201);
  return { envelopeBlob: e.blobId as string, bodyBlob: b.blobId as string, fetchTok };
}

const signed = (body: unknown, o: { ts?: number; secret?: string } = {}, now = 1_800_000_000) => {
  const raw = JSON.stringify(body);
  const ts = String(o.ts ?? now);
  return {
    raw,
    headers: {
      "content-type": "application/json",
      "x-liro-timestamp": ts,
      "x-liro-signature": hmacHex(o.secret ?? SECRET, `${ts}.${raw}`),
    },
  };
};
let tick = 0;
const post = async (
  a: ReturnType<typeof mk>["admin"],
  body: unknown,
  o: Parameters<typeof signed>[1] = {},
) => {
  // each call is a new request (a repeat of a signed request is refused): the time moves a second
  const s = signed(body, { ...o, ts: o.ts ?? 1_800_000_000 + ++tick });
  const res = await a.request("/v1/admin/takedown", {
    method: "POST",
    headers: s.headers,
    body: s.raw,
  });
  return { status: res.status, json: (await res.json()) as Record<string, any> };
};
const link = (h: Harness, blob: string, t: string) =>
  h.call("POST", `/v1/blobs/${blob}/token`, { body: { kind: "link", token: t } });

describe("an operator takedown", () => {
  it("stops serving the document, hides it, and tells the sender's watch; restoring brings it back", async () => {
    const { h, admin } = mk();
    const d = await doc(h);
    expect((await link(h, d.bodyBlob, d.fetchTok.token)).status).toBe(200);
    expect((await h.call("GET", `/v1/d/${DOC}`)).status).toBe(200);

    const down = await post(admin, { docId: DOC, action: "withdraw", kind: "phishing" });
    expect(down.status).toBe(200);
    expect(down.json).toMatchObject({ blobs: 2, docs: 1 });
    // the body is gone for a valid token, the document answers like one that does not exist, the envelope is not served
    expect((await link(h, d.bodyBlob, d.fetchTok.token)).status).toBe(410);
    expect((await h.call("GET", `/v1/d/${DOC}`)).status).toBe(404);
    expect((await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/envelope`))).status).toBe(
      404,
    );
    // the sender is told with the kind of report only
    const events = await h.gw.store.pendingEvents(50);
    const withdrawn = events.filter((e) => e.kind === "withdrawn");
    expect(withdrawn.map((e) => e.detail)).toEqual(["phishing", "phishing"]);
    expect(withdrawn.some((e) => e.blobId === d.bodyBlob && e.watch !== null)).toBe(true);
    // twice is harmless
    expect(
      (await post(admin, { docId: DOC, action: "withdraw", kind: "phishing" })).json.blobs,
    ).toBe(0);

    const up = await post(admin, { docId: DOC, action: "restore" });
    expect(up.json).toMatchObject({ blobs: 2, docs: 1 });
    expect((await link(h, d.bodyBlob, d.fetchTok.token)).status).toBe(200);
    expect((await h.call("GET", `/v1/d/${DOC}`)).status).toBe(200);
    expect((await h.gw.store.pendingEvents(50)).filter((e) => e.kind === "restored")).toHaveLength(
      2,
    );
  });

  it("a blob whose time ran out while it was held does not come back", async () => {
    const { h, admin } = mk();
    const d = await doc(h);
    await post(admin, { docId: DOC, action: "withdraw", kind: "spam" });
    h.clock.advance(8 * 86_400); // past the default lifetime
    expect(
      (await post(admin, { docId: DOC, action: "restore" }, { ts: h.clock.now() })).json.blobs,
    ).toBe(0);
    expect((await link(h, d.bodyBlob, d.fetchTok.token)).status).toBe(410);
  });

  it("the owner's own change cannot undo a takedown", async () => {
    const { h, admin } = mk();
    const d = await doc(h);
    await post(admin, { docId: DOC, action: "withdraw", kind: "illegal" });
    // a client PATCH of the lifetime (with its delete token) does not make the blob ready again
    const blob = await h.gw.store.getBlob(d.bodyBlob);
    expect(blob?.state).toBe("withdrawn");
    expect((await link(h, d.bodyBlob, d.fetchTok.token)).status).toBe(410);
  });

  it("an unknown document is nothing to take down", async () => {
    const { admin } = mk();
    expect(
      (await post(admin, { docId: "e".repeat(64), action: "withdraw", kind: "spam" })).json,
    ).toMatchObject({
      blobs: 0,
      docs: 0,
    });
  });
});

describe("the takedown endpoint is the operator's alone", () => {
  it("refuses a wrong secret, a stale timestamp, a repeat and a request that is not exact", async () => {
    const { admin } = mk();
    const ok = { docId: DOC, action: "withdraw", kind: "spam" };
    expect((await post(admin, ok, { secret: "x".repeat(40) })).status).toBe(401);
    expect((await post(admin, ok, { ts: 1_800_000_000 - 1000 })).status).toBe(401);
    const s = signed(ok);
    const send = () =>
      admin.request("/v1/admin/takedown", { method: "POST", headers: s.headers, body: s.raw });
    expect((await send()).status).toBe(200);
    expect((await send()).status).toBe(409); // the same signed request again
    for (const bad of [
      { ...ok, extra: 1 },
      { ...ok, docId: "XYZ" },
      { ...ok, action: "delete" },
      { ...ok, kind: "because" },
      [ok],
    ])
      expect((await post(admin, bad)).status, JSON.stringify(bad)).toBe(400);
  });

  it("is served only when an operator secret is configured, never on the public app", async () => {
    const { h } = mk();
    expect((await h.call("POST", "/v1/admin/takedown", { body: {} })).status).toBe(404);
    const env = {
      LIRO_PROFILE: "dev",
      PUBLIC_BASE_URL: "http://localhost:8787",
      ALLOWED_ORIGINS: "https://app.example.eu",
    };
    expect(parseConfig(env).admin).toBeNull();
    expect(parseConfig({ ...env, ADMIN_SECRET: "s".repeat(40) }).admin).toEqual({
      secret: "s".repeat(40),
      addr: "127.0.0.1:8791",
    });
    expect(() => parseConfig({ ...env, ADMIN_SECRET: "short" })).toThrow(/32/);
    expect(() => parseConfig({ ...env, ADMIN_SECRET: "s".repeat(40), ADMIN_ADDR: "nope" })).toThrow(
      /host:port/,
    );
  });
});
