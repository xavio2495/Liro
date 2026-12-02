import { hmacHex } from "@liro/service-kit";
import { afterEach, describe, expect, it } from "vitest";
import { createAdminApp } from "../src/admin.js";
import { parseConfig } from "../src/config.js";
import { bytes, type Harness, makeHarness, sha256, token } from "./support/harness.js";
import { pgStore } from "./support/pg.js";

const SECRET = "o".repeat(40);
const DOC = "d".repeat(64);
const ROOM = "a".repeat(64);
const live: Harness[] = [];
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});

async function mk(kind: "sqlite" | "pg" = "sqlite") {
  const pg = kind === "pg" ? await pgStore() : undefined;
  const h = makeHarness({
    overrides: { manifestHashOf: (b: Uint8Array) => sha256(b), ...(pg ? { store: pg.store } : {}) },
  });
  live.push(h);
  if (pg) expect(h.gw.store).toBe(pg.store); // the run really is on Postgres
  const admin = createAdminApp({ store: h.gw.store, secret: SECRET, clock: h.clock });
  return { h, admin };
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
  a: Awaited<ReturnType<typeof mk>>["admin"],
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

/** A registered document, with the owner's delete token kept so the owner can act on it. */
async function doc2(h: Harness, o: { epoch?: number; seed?: number } = {}) {
  const seed = o.seed ?? 11;
  const envelope = bytes(600, seed);
  const body = bytes(2000, seed + 1);
  const fetchTok = token();
  const del = token();
  const init = await h.call("POST", "/v1/uploads", {
    body: {
      roomId: ROOM,
      blobs: [
        {
          role: "envelope",
          size: envelope.length,
          sha256: sha256(envelope),
          deleteVerifier: del.h,
        },
        {
          role: "body",
          size: body.length,
          sha256: sha256(body),
          deleteVerifier: del.h,
          fetchVerifiers: [{ kind: "link", id: "k", h: fetchTok.h }],
        },
      ],
    },
  });
  expect(init.status).toBe(201);
  const [e, b] = init.json.blobs;
  await h.send(e.partUrls[0], envelope);
  await h.send(b.partUrls[0], body);
  await h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
    bearer: init.json.uploadCap,
    body: { blobs: init.json.blobs.map((x: { blobId: string }) => ({ blobId: x.blobId })) },
  });
  const reg = await h.call("POST", `/v1/d/${DOC}/register`, {
    bearer: init.json.uploadCap,
    body: {
      roomId: ROOM,
      epoch: o.epoch ?? 0,
      manifestHash: sha256(envelope),
      envelopeBlobId: e.blobId,
      bodyBlobId: b.blobId,
      sizePadded: body.length,
    },
  });
  return { envelopeBlob: e.blobId as string, bodyBlob: b.blobId as string, fetchTok, del, reg };
}

const KIND = (process.env.LIRO_TEST_STORE === "sqlite" ? "sqlite" : "pg") as "sqlite" | "pg";

describe("what an owner can undo of an operator's takedown, and what the operator's restore undoes", () => {
  // GTD-1: the takedown marks every blob of the document, including one the OWNER had already stopped sharing (state
  // withdrawn). The restore then sets every marked blob to `ready`. So an owner who pressed "stop sharing" has the link working
  // again after an unrelated report was taken down and lifted.
  it("a blob the owner had withdrawn stays withdrawn after the operator takes the document down and lifts it", async () => {
    const { h, admin } = await mk(KIND);
    const d = await doc2(h);
    const w = await h.call("PATCH", `/v1/blobs/${d.bodyBlob}`, {
      bearer: d.del.token,
      body: { withdraw: true },
    });
    expect(w.status).toBeLessThan(300);
    expect((await link(h, d.bodyBlob, d.fetchTok.token)).status).toBe(410);
    await post(admin, { docId: DOC, action: "withdraw", kind: "spam" });
    await post(admin, { docId: DOC, action: "restore" });
    expect((await link(h, d.bodyBlob, d.fetchTok.token)).status).toBe(410);
  });

  // GTD-2: the takedown covers the registrations that exist when it is made. A registration made afterwards for the same
  // docId (the owner's upload cap is still good) has its own blobs, which carry no takedown.
  it("a new registration of a taken-down document does not bring it back", async () => {
    const { h, admin } = await mk(KIND);
    const first = await doc2(h);
    await post(admin, { docId: DOC, action: "withdraw", kind: "illegal" });
    const again = await doc2(h, { epoch: 1, seed: 40 });
    // the registration is refused (a blob that is not registered as a document is not that document: under the chain policy it
    // is not served at all, and the document id still resolves to nothing)
    expect(again.reg.status).toBe(409);
    expect((await h.call("GET", `/v1/d/${DOC}`)).status).toBe(404);
    expect((await link(h, first.bodyBlob, first.fetchTok.token)).status).toBe(410);
  });

  // GTD-3: the owner may delete a blob while it is taken down (state `deleted`, the object is gone). The operator's restore
  // writes `ready` over whatever state the blob is in, so a deleted blob is marked ready again with nothing behind it.
  it("a blob the owner deleted while it was held stays deleted when the operator lifts the takedown", async () => {
    const { h, admin } = await mk(KIND);
    const d = await doc2(h);
    await post(admin, { docId: DOC, action: "withdraw", kind: "spam" });
    const del = await h.call("DELETE", `/v1/blobs/${d.bodyBlob}`, { bearer: d.del.token });
    expect(del.status).toBeLessThan(300);
    expect((await h.gw.store.getBlob(d.bodyBlob))?.state).toBe("deleted");
    expect((await post(admin, { docId: DOC, action: "restore" })).status).toBe(200);
    expect((await h.gw.store.getBlob(d.bodyBlob))?.state).toBe("deleted");
  });

  it("a second takedown and a second restore change nothing", async () => {
    const { h, admin } = await mk(KIND);
    await doc2(h);
    expect((await post(admin, { docId: DOC, action: "withdraw", kind: "spam" })).json.blobs).toBe(
      2,
    );
    expect((await post(admin, { docId: DOC, action: "withdraw", kind: "spam" })).json.blobs).toBe(
      0,
    );
    expect((await post(admin, { docId: DOC, action: "restore" })).json.blobs).toBe(2);
    expect((await post(admin, { docId: DOC, action: "restore" })).json.blobs).toBe(0);
  });
});

describe("the private endpoint's input handling", () => {
  it("a signature in another case, and odd timestamps, are refused", async () => {
    const { admin } = await mk(KIND);
    const ok = { docId: DOC, action: "withdraw", kind: "spam" };
    const s = signed(ok);
    const sig = s.headers["x-liro-signature"] as string;
    const send = (headers: Record<string, string>) =>
      admin.request("/v1/admin/takedown", { method: "POST", headers, body: s.raw });
    expect((await send({ ...s.headers, "x-liro-signature": sig.toUpperCase() })).status).toBe(401);
    for (const ts of ["+1800000000", "1.8e9", "1800000000.5", "-1", "9".repeat(13)])
      expect((await send({ ...s.headers, "x-liro-timestamp": ts })).status, ts).toBe(401);
  });

  it("a large body without a length is cut off while it is read, before the secret is looked at", async () => {
    const { admin } = await mk(KIND);
    let pulled = 0;
    const chunk = new Uint8Array(64 * 1024).fill(0x61);
    const stream = new ReadableStream<Uint8Array>({
      pull(c) {
        if (pulled >= 64 * 1024 * 1024) return c.close();
        pulled += chunk.length;
        c.enqueue(chunk);
      },
    });
    const res = await admin.request("/v1/admin/takedown", {
      method: "POST",
      headers: { "x-liro-timestamp": "1800000000", "x-liro-signature": "00" },
      body: stream,
      duplex: "half",
    });
    expect([401, 413]).toContain(res.status);
    expect(pulled).toBeLessThan(1024 * 1024);
  });

  it("only the one path exists, and only POST", async () => {
    const { admin } = await mk(KIND);
    for (const [m, p] of [
      ["GET", "/v1/admin/takedown"],
      ["PUT", "/v1/admin/takedown"],
      ["POST", "/v1/admin"],
      ["POST", "/v1/admin/takedown/x"],
      ["POST", "/v1/admin/shell"],
    ] as const) {
      const r = await admin.request(p, { method: m, body: m === "GET" ? undefined : "{}" });
      expect([404, 405], `${m} ${p}`).toContain(r.status);
    }
  });
});
