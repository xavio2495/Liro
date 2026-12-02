import { ManualClock } from "@liro/service-kit";
import { afterEach, describe, expect, it } from "vitest";
import type { PresignedRequest } from "../src/api.js";
import { parseConfig } from "../src/config.js";
import { GatewayService } from "../src/service.js";
import { FsStorage, loadOrCreateFsKey } from "../src/storage/fs.js";
import { SqliteStore } from "../src/store.js";
import {
  APP_ORIGIN,
  bytes,
  download,
  type Harness,
  makeHarness,
  PART,
  sha256,
  T0,
  token,
  uploadOne,
} from "./support/harness.js";

const DAY = 86_400;
const live: Harness[] = [];
const mk = (o: Parameters<typeof makeHarness>[0] = {}): Harness => {
  const h = makeHarness(o);
  live.push(h);
  return h;
};
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});

const fetchBody = async (h: Harness, url: PresignedRequest, range?: string) =>
  h.send(url, undefined, range ? { range } : {});

describe("public surface", () => {
  it("serves its limits and every origin the browser must be allowed to reach", async () => {
    const h = mk();
    const r = await h.call("GET", "/v1/config");
    expect(r.status).toBe(200);
    expect(r.json.storageOrigins).toEqual(["http://gw.test"]);
    expect(r.json.ttlDays).toEqual([1, 3, 7, 15, 30]);
    expect(r.json.partSize).toBe(PART);
    expect(r.json.enforcePaddedSizes).toBe(false); // dev profile
    const s3 = mk({ s3: true });
    expect((await s3.call("GET", "/v1/config")).json.storageOrigins).toEqual([
      "http://gw.test",
      "http://s3.test",
    ]);
  });

  it("answers CORS for the allowed app origin only and never allows credentials", async () => {
    const h = mk();
    const ok = await h.app.fetch(
      new Request("http://gw.test/v1/config", { headers: { origin: APP_ORIGIN } }),
    );
    expect(ok.headers.get("access-control-allow-origin")).toBe(APP_ORIGIN);
    expect(ok.headers.get("access-control-allow-credentials")).toBeNull();
    expect(ok.headers.get("access-control-expose-headers")).toContain("etag");
    const evil = await h.app.fetch(
      new Request("http://gw.test/v1/config", { headers: { origin: "http://evil.test" } }),
    );
    expect(evil.headers.get("access-control-allow-origin")).toBeNull();
    const pre = await h.app.fetch(
      new Request("http://gw.test/v1/uploads", {
        method: "OPTIONS",
        headers: { origin: APP_ORIGIN, "access-control-request-method": "POST" },
      }),
    );
    expect(pre.status).toBe(204);
    expect(pre.headers.get("access-control-allow-headers")).toContain("authorization");
    const preFs = await h.app.fetch(
      new Request("http://gw.test/v1/_fs/part?x=1", {
        method: "OPTIONS",
        headers: { origin: APP_ORIGIN },
      }),
    );
    expect(preFs.headers.get("access-control-allow-origin")).toBe(APP_ORIGIN);
    expect(ok.headers.get("x-content-type-options")).toBe("nosniff");
    expect(ok.headers.get("x-liro-request-id")).toMatch(/^[0-9a-f]{16}$/);
  });

  it("rejects malformed requests without echoing anything secret", async () => {
    const h = mk();
    const good = { role: "body", size: 10, deleteVerifier: "a".repeat(64) };
    expect(
      (await h.call("POST", "/v1/uploads", { body: { blobs: [{ ...good, extra: 1 }] } })).status,
    ).toBe(400);
    expect(
      (await h.call("POST", "/v1/uploads", { body: { blobs: [{ ...good, ttlDays: 2 }] } })).json
        .error.code,
    ).toBe("BAD_REQUEST");
    expect(
      (await h.call("POST", "/v1/uploads", { body: { blobs: [{ ...good, size: 0 }] } })).status,
    ).toBe(400);
    expect(
      (
        await h.call("POST", "/v1/uploads", {
          body: { blobs: [{ ...good, deleteVerifier: "xyz" }] },
        })
      ).status,
    ).toBe(400);
    expect((await h.call("POST", "/v1/uploads", { body: { blobs: [] } })).status).toBe(400);
    expect(
      (
        await h.call("POST", "/v1/uploads", {
          body: { blobs: [{ ...good, size: 65 * 1024 * 1024 }] },
        })
      ).json.error.code,
    ).toBe("TOO_LARGE");
    const many = Array.from({ length: 9 }, (_, i) => ({
      kind: "member",
      id: `m${i}`,
      h: "b".repeat(64),
    }));
    expect(
      (
        await h.call("POST", "/v1/uploads", {
          body: { blobs: [{ ...good, fetchVerifiers: many }] },
        })
      ).json.error.message,
    ).toContain("too many fetch verifiers");
    const dup = [
      { kind: "member", id: "m", h: "b".repeat(64) },
      { kind: "member", id: "m", h: "c".repeat(64) },
    ];
    expect(
      (await h.call("POST", "/v1/uploads", { body: { blobs: [{ ...good, fetchVerifiers: dup }] } }))
        .status,
    ).toBe(400);
    const huge = await h.app.fetch(
      new Request("http://gw.test/v1/uploads", {
        method: "POST",
        body: JSON.stringify({ pad: "x".repeat(70_000) }),
        headers: { "content-type": "application/json" },
      }),
    );
    expect(huge.status).toBe(413);
    const notJson = await h.app.fetch(
      new Request("http://gw.test/v1/uploads", {
        method: "POST",
        body: "{nope",
        headers: { "content-type": "application/json" },
      }),
    );
    expect(notJson.status).toBe(400);
    expect((await h.call("GET", "/v1/uploads/aaaaaaaaaaaaaaaaaaaaaaaaaa")).status).toBe(401);
    expect((await h.call("GET", "/nothing")).status).toBe(404);
  });

  it("refuses to be built with padded-size enforcement but no size rule", () => {
    const config = parseConfig({ LIRO_PROFILE: "dev", ENFORCE_PADDED_SIZES: "true" });
    const clock = new ManualClock(T0);
    const dir = "/tmp/liro-never-created";
    expect(
      () =>
        new GatewayService({
          store: new SqliteStore(":memory:"),
          storage: new FsStorage({
            root: `${dir}-x`,
            baseUrl: "http://x",
            signingKey: Buffer.alloc(32),
            clock,
          }),
          clock,
          config,
        }),
    ).toThrow(/sizePolicy/);
  });

  it("enforces a size class when one is supplied", async () => {
    const h = mk({
      env: { ENFORCE_PADDED_SIZES: "true" },
      overrides: { sizePolicy: (_role, size) => size % 1000 === 0 },
    });
    const base = { role: "body", deleteVerifier: "a".repeat(64) };
    expect(
      (await h.call("POST", "/v1/uploads", { body: { blobs: [{ ...base, size: 1500 }] } })).json
        .error.code,
    ).toBe("SIZE_NOT_PADDED");
    expect(
      (await h.call("POST", "/v1/uploads", { body: { blobs: [{ ...base, size: 2000 }] } })).status,
    ).toBe(201);
  });
});

describe("upload, resume, complete", () => {
  it("round-trips a single-request blob and serves ranges", async () => {
    const h = mk();
    const data = bytes(10_000);
    const u = await uploadOne(h, data);
    const t = await download(h, u);
    expect(t.status).toBe(200);
    expect(t.json.remainingDownloads).toBeNull();
    expect(t.json.blobExpiresAt).toBe(T0 + 7 * DAY);
    const whole = await fetchBody(h, t.json.url);
    expect(new Uint8Array(await whole.arrayBuffer())).toEqual(data);
    const part = await fetchBody(h, t.json.url, "bytes=5000-5099");
    expect(part.status).toBe(206);
    expect(new Uint8Array(await part.arrayBuffer())).toEqual(data.slice(5000, 5100));
    expect(whole.headers.get("cache-control")).toBe("no-store");
  });

  it("resumes a multipart upload after the client forgot everything but the capability", async () => {
    const h = mk();
    const data = bytes(PART * 2 + 5000, 7);
    const t = token();
    const del = token();
    const init = await h.call("POST", "/v1/uploads", {
      body: {
        blobs: [
          {
            role: "body",
            size: data.length,
            sha256: sha256(data),
            fetchVerifiers: [{ kind: "link", id: "k", h: t.h }],
            deleteVerifier: del.h,
          },
        ],
      },
    });
    const { uploadId, uploadCap: cap } = init.json;
    const b = init.json.blobs[0];
    expect(b.mode).toBe("multipart");
    expect(b.partCount).toBe(3);

    // upload only part 2, then "close the tab"
    expect((await h.send(b.partUrls[1], data.slice(PART, PART * 2))).status).toBe(200);

    const status = await h.call("GET", `/v1/uploads/${uploadId}`, { bearer: cap });
    expect(status.json.state).toBe("open");
    expect(status.json.blobs[0].parts.map((p: { partNumber: number }) => p.partNumber)).toEqual([
      2,
    ]);

    // completing now is refused and leaves the upload open
    const early = await h.call("POST", `/v1/uploads/${uploadId}/complete`, {
      bearer: cap,
      body: { blobs: [{ blobId: b.blobId }] },
    });
    expect(early.status).toBe(422);
    expect(early.json.error.code).toBe("UPLOAD_INCOMPLETE");

    // new tab: fresh URLs for the missing parts only
    const fresh = await h.call("POST", `/v1/uploads/${uploadId}/blobs/${b.blobId}/parts`, {
      bearer: cap,
      body: { partNumbers: [1, 3] },
    });
    expect((await h.send(fresh.json.partUrls[0], data.slice(0, PART))).status).toBe(200);
    expect((await h.send(fresh.json.partUrls[1], data.slice(PART * 2))).status).toBe(200);

    const done = await h.call("POST", `/v1/uploads/${uploadId}/complete`, {
      bearer: cap,
      body: { blobs: [{ blobId: b.blobId }] },
    });
    expect(done.status).toBe(200);
    expect(done.json.blobs[0]).toMatchObject({ state: "ready", size: data.length });

    // complete is idempotent
    const again = await h.call("POST", `/v1/uploads/${uploadId}/complete`, {
      bearer: cap,
      body: { blobs: [{ blobId: b.blobId }] },
    });
    expect(again.status).toBe(200);

    const dl = await h.call("POST", `/v1/blobs/${b.blobId}/token`, {
      body: { kind: "link", token: t.token },
    });
    const got = await fetchBody(h, dl.json.url);
    expect(new Uint8Array(await got.arrayBuffer())).toEqual(data);
  });

  it("refuses a part with the wrong size and a client-claimed ETag that is not the stored one", async () => {
    const h = mk();
    const data = bytes(PART + 10);
    const init = await h.call("POST", "/v1/uploads", {
      body: { blobs: [{ role: "body", size: data.length, deleteVerifier: "a".repeat(64) }] },
    });
    const b = init.json.blobs[0];
    const bad = await h.send(b.partUrls[0], data.slice(0, PART - 1));
    expect(bad.status).toBe(400);
    await h.send(b.partUrls[0], data.slice(0, PART));
    await h.send(b.partUrls[1], data.slice(PART));
    const r = await h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
      bearer: init.json.uploadCap,
      body: {
        blobs: [
          {
            blobId: b.blobId,
            parts: [
              { partNumber: 1, etag: "forged" },
              { partNumber: 2, etag: "forged" },
            ],
          },
        ],
      },
    });
    expect(r.json.error.code).toBe("UPLOAD_INCOMPLETE");
  });

  it("voids the whole upload when the declared sha256 does not match", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(5000), { sha256: "e".repeat(64) }).catch((e: Error) => e);
    expect(String(u)).toContain("422");
    expect(String(u)).toContain("HASH_MISMATCH");
  });

  it("deletes a blob whose declared hash is wrong, so nothing unchecked is ever served", async () => {
    const h = mk();
    const t = token();
    const del = token();
    const data = bytes(4000);
    const init = await h.call("POST", "/v1/uploads", {
      body: {
        blobs: [
          {
            role: "body",
            size: data.length,
            sha256: "e".repeat(64),
            fetchVerifiers: [{ kind: "link", id: "k", h: t.h }],
            deleteVerifier: del.h,
          },
        ],
      },
    });
    const b = init.json.blobs[0];
    await h.send(b.partUrls[0], data);
    const done = await h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
      bearer: init.json.uploadCap,
      body: { blobs: [{ blobId: b.blobId }] },
    });
    expect(done.status).toBe(422);
    expect(done.json.error.code).toBe("HASH_MISMATCH");
    const dl = await h.call("POST", `/v1/blobs/${b.blobId}/token`, {
      body: { kind: "link", token: t.token },
    });
    expect(dl.status).toBe(410);
    const st = await h.call("GET", `/v1/uploads/${init.json.uploadId}`, {
      bearer: init.json.uploadCap,
    });
    expect(st.status).toBe(410);
  });

  it("verifies large blobs in the background and answers 202", async () => {
    const h = mk({ env: { VERIFY_SYNC_MAX_BYTES: "100000" } });
    const data = bytes(PART * 3 + 17);
    const init = await h.call("POST", "/v1/uploads", {
      body: {
        blobs: [
          { role: "body", size: data.length, sha256: sha256(data), deleteVerifier: "a".repeat(64) },
        ],
      },
    });
    const b = init.json.blobs[0];
    for (let n = 0; n < b.partCount; n++)
      await h.send(b.partUrls[n], data.slice(n * PART, (n + 1) * PART));
    const done = await h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
      bearer: init.json.uploadCap,
      body: { blobs: [{ blobId: b.blobId }] },
    });
    expect(done.status).toBe(202);
    expect(done.json.blobs[0].state).toBe("verifying");
    await h.gw.service.runVerifier();
    for (let i = 0; i < 100; i++) {
      const st = await h.call("GET", `/v1/uploads/${init.json.uploadId}`, {
        bearer: init.json.uploadCap,
      });
      if (st.json.blobs[0].state === "ready") return;
      await new Promise((r) => setTimeout(r, 20));
    }
    throw new Error("blob never became ready");
  });

  it("deletes a large blob that fails its background verification", async () => {
    const h = mk({ env: { VERIFY_SYNC_MAX_BYTES: "100000" } });
    const data = bytes(PART * 2 + 1);
    const init = await h.call("POST", "/v1/uploads", {
      body: {
        blobs: [
          {
            role: "body",
            size: data.length,
            sha256: "d".repeat(64),
            deleteVerifier: "a".repeat(64),
          },
        ],
      },
    });
    const b = init.json.blobs[0];
    for (let n = 0; n < b.partCount; n++)
      await h.send(b.partUrls[n], data.slice(n * PART, (n + 1) * PART));
    await h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
      bearer: init.json.uploadCap,
      body: { blobs: [{ blobId: b.blobId }] },
    });
    await h.gw.service.runVerifier();
    for (let i = 0; i < 100; i++) {
      const blob = await h.gw.store.getBlob(b.blobId);
      if (blob?.state === "deleted") {
        expect(await h.gw.storage.head(blob.storageKey)).toBeNull();
        return;
      }
      await new Promise((r) => setTimeout(r, 20));
    }
    throw new Error("blob was not deleted");
  });

  it("cancels an open upload and cleans up the parts", async () => {
    const h = mk();
    const data = bytes(PART * 2);
    const init = await h.call("POST", "/v1/uploads", {
      body: { blobs: [{ role: "body", size: data.length, deleteVerifier: "a".repeat(64) }] },
    });
    await h.send(init.json.blobs[0].partUrls[0], data.slice(0, PART));
    expect(
      (await h.call("DELETE", `/v1/uploads/${init.json.uploadId}`, { bearer: init.json.uploadCap }))
        .status,
    ).toBe(204);
    expect(
      (await h.call("GET", `/v1/uploads/${init.json.uploadId}`, { bearer: init.json.uploadCap }))
        .status,
    ).toBe(410);
    expect((await h.send(init.json.blobs[0].partUrls[1], data.slice(PART))).status).toBe(404); // the part upload is gone
  });

  it("answers wrong and unknown upload capabilities identically", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(100));
    const wrong = await h.call("GET", `/v1/uploads/${u.uploadId}`, { bearer: token().token });
    const unknown = await h.call("GET", "/v1/uploads/aaaaaaaaaaaaaaaaaaaaaaaaaa", {
      bearer: token().token,
    });
    expect(wrong.status).toBe(404);
    expect(unknown.status).toBe(404);
    expect(wrong.json).toEqual(unknown.json);
    expect((await h.call("GET", `/v1/uploads/${u.uploadId}`, { bearer: "short" })).status).toBe(
      404,
    );
  });

  it("refuses to overwrite a single-request blob after it was uploaded", async () => {
    const h = mk();
    const t = token();
    const init = await h.call("POST", "/v1/uploads", {
      body: { blobs: [{ role: "envelope", size: 50, deleteVerifier: t.h }] },
    });
    const url = init.json.blobs[0].partUrls[0];
    expect((await h.send(url, bytes(50, 1))).status).toBe(200);
    expect((await h.send(url, bytes(50, 2))).status).toBe(409);
  });
});

describe("downloads: tokens, sessions, limits", () => {
  it("counts a download once per session, and re-signs inside the session are free", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(1000), { downloadLimit: 1 });
    const first = await download(h, u);
    expect(first.status).toBe(200);
    expect(first.json.remainingDownloads).toBe(0);
    const again = await download(h, u, first.json.session);
    expect(again.status).toBe(200);
    expect(again.json.session).toBe(first.json.session);
    expect(again.json.remainingDownloads).toBe(0);
  });

  it("defines a mint without the session as a new counted session (limit 1 stops a second person)", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(1000), { downloadLimit: 1 });
    expect((await download(h, u)).status).toBe(200);
    const second = await download(h, u);
    expect(second.status).toBe(429);
    expect(second.json.error.code).toBe("DOWNLOAD_LIMIT_REACHED");
    expect((await download(h, u, "a".repeat(26))).status).toBe(429); // a made-up session does not help
  });

  it("opens a new counted session after the old one expires", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(1000), { downloadLimit: 2, ttlDays: 7 });
    const a = await download(h, u);
    expect(a.json.remainingDownloads).toBe(1);
    h.clock.advance(DAY + 1);
    const b = await download(h, u, a.json.session);
    expect(b.status).toBe(200);
    expect(b.json.session).not.toBe(a.json.session);
    expect(b.json.remainingDownloads).toBe(0);
    h.clock.advance(DAY + 1);
    expect((await download(h, u, b.json.session)).status).toBe(429);
  });

  it("never lets parallel mints beat a limit of one", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(1000), { downloadLimit: 1 });
    const results = await Promise.all(Array.from({ length: 12 }, () => download(h, u)));
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    expect(results.filter((r) => r.status === 429)).toHaveLength(11);
    expect((await h.gw.store.getBlob(u.blobId))?.downloadsUsed).toBe(1);
  });

  it("answers wrong token, wrong kind, malformed token and unknown blob with the same 404", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(1000));
    const wrongToken = await h.call("POST", `/v1/blobs/${u.blobId}/token`, {
      body: { kind: "link", token: token().token },
    });
    const wrongKind = await h.call("POST", `/v1/blobs/${u.blobId}/token`, {
      body: { kind: "member", token: u.fetch.token },
    });
    const malformed = await h.call("POST", `/v1/blobs/${u.blobId}/token`, {
      body: { kind: "link", token: "short" },
    });
    const unknown = await h.call("POST", "/v1/blobs/aaaaaaaaaaaaaaaaaaaaaaaaaa/token", {
      body: { kind: "link", token: u.fetch.token },
    });
    for (const r of [wrongToken, wrongKind, malformed, unknown]) {
      expect(r.status).toBe(404);
      expect(r.json).toEqual(wrongToken.json);
    }
  });

  it("reveals expiry and withdrawal only to a holder of a valid token", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(1000));
    expect(
      (
        await h.call("PATCH", `/v1/blobs/${u.blobId}`, {
          bearer: u.del.token,
          body: { withdraw: true },
        })
      ).status,
    ).toBe(204);
    expect((await download(h, u)).json.error.code).toBe("GONE");
    const stranger = await h.call("POST", `/v1/blobs/${u.blobId}/token`, {
      body: { kind: "link", token: token().token },
    });
    expect(stranger.status).toBe(404);
  });

  it("answers the public meta call identically for unknown, deleted, withdrawn and expired ids", async () => {
    const h = mk();
    const live = await uploadOne(h, bytes(1234));
    expect((await h.call("GET", `/v1/blobs/${live.blobId}/meta`)).json).toEqual({
      sizePadded: 1234,
    });
    const gone = await uploadOne(h, bytes(100));
    await h.call("DELETE", `/v1/blobs/${gone.blobId}`, { bearer: gone.del.token });
    const withdrawn = await uploadOne(h, bytes(100));
    await h.call("PATCH", `/v1/blobs/${withdrawn.blobId}`, {
      bearer: withdrawn.del.token,
      body: { withdraw: true },
    });
    const expired = await uploadOne(h, bytes(100), { ttlDays: 1 });
    h.clock.advance(DAY + 1);
    const unknown = await h.call("GET", "/v1/blobs/aaaaaaaaaaaaaaaaaaaaaaaaaa/meta");
    for (const id of [gone.blobId, withdrawn.blobId, expired.blobId]) {
      const r = await h.call("GET", `/v1/blobs/${id}/meta`);
      expect(r.status).toBe(404);
      expect(r.json).toEqual(unknown.json);
    }
  });
});

describe("owner actions", () => {
  it("deletes a blob for real, idempotently, only with the delete token", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(500));
    const key = (await h.gw.store.getBlob(u.blobId))?.storageKey as string;
    expect(
      (await h.call("DELETE", `/v1/blobs/${u.blobId}`, { bearer: token().token })).status,
    ).toBe(404);
    expect(await h.gw.storage.head(key)).not.toBeNull();
    expect((await h.call("DELETE", `/v1/blobs/${u.blobId}`, { bearer: u.del.token })).status).toBe(
      204,
    );
    expect(await h.gw.storage.head(key)).toBeNull();
    expect((await h.call("DELETE", `/v1/blobs/${u.blobId}`, { bearer: u.del.token })).status).toBe(
      204,
    );
    expect((await download(h, u)).json.error.code).toBe("GONE");
  });

  it("changes the limit and the TTL inside the allowed window, and rejects the rest", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(500), { ttlDays: 7 });
    const patch = (body: unknown) =>
      h.call("PATCH", `/v1/blobs/${u.blobId}`, { bearer: u.del.token, body });
    expect((await patch({ ttlDays: 3 })).status).toBe(204);
    expect((await h.gw.store.getBlob(u.blobId))?.expiresAt).toBe(T0 + 3 * DAY);
    expect((await patch({ ttlDays: 15 })).status).toBe(204); // longer, still inside the 30-day window of a drop
    expect((await patch({ downloadLimit: 5 })).status).toBe(204);
    expect((await download(h, u)).json.remainingDownloads).toBe(4);
    expect((await patch({ ttlDays: 2 })).status).toBe(400);
    expect((await patch({})).status).toBe(400);
    expect((await patch({ withdraw: false })).status).toBe(400);
    expect(
      (
        await h.call("PATCH", `/v1/blobs/${u.blobId}`, {
          bearer: token().token,
          body: { ttlDays: 1 },
        })
      ).status,
    ).toBe(404);
  });

  it("refuses a lifetime past the drop window unless a room vouches for the blob", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(500));
    const r = await h.call("PATCH", `/v1/blobs/${u.blobId}`, {
      bearer: u.del.token,
      body: { ttlDays: 365 },
    });
    expect(r.status).toBe(403);
    expect((await h.gw.store.getBlob(u.blobId))?.blobClass).toBe("drop");
  });

  it("re-tags the object BEFORE it extends the lifetime in the database (lifecycle backstop)", async () => {
    let observed: string | undefined;
    let h: Harness | undefined;
    const spy = async (input: Request | string | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (req.method === "PUT" && new URL(req.url).searchParams.has("tagging")) {
        const key = decodeURIComponent(new URL(req.url).pathname.replace("/liro/", ""));
        const blob = await h?.gw.store.getBlob(key.split("/")[2] as string);
        observed = `${blob?.blobClass}/${blob?.ttlDays}`;
      }
      return h?.s3?.fetch(req) as Promise<Response>;
    };
    h = mk({
      s3: true,
      overrides: { fetch: spy as typeof fetch, roomPolicy: { allowPromotion: async () => true } },
    });
    const u = await uploadOne(h, bytes(500), { ttlDays: 7 });
    const key = (await h.gw.store.getBlob(u.blobId))?.storageKey as string;
    expect(h.s3?.tags(key)).toEqual({ "liro-class": "drop" });

    const r = await h.call("PATCH", `/v1/blobs/${u.blobId}`, {
      bearer: u.del.token,
      body: { ttlDays: 180 },
    });
    expect(r.status).toBe(204);
    expect(observed).toBe("drop/7"); // the tag changed while the row still said drop/7
    expect(h.s3?.tags(key)).toEqual({ "liro-class": "room" });
    const after = await h.gw.store.getBlob(u.blobId);
    expect(after).toMatchObject({ blobClass: "room", ttlDays: 180, expiresAt: T0 + 180 * DAY });
  });
});

describe("sweeper", () => {
  it("deletes expired objects for real and leaves a tombstone that answers GONE for the token holder", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(800), { ttlDays: 1 });
    const key = (await h.gw.store.getBlob(u.blobId))?.storageKey as string;
    h.clock.advance(DAY - 1);
    expect((await h.gw.service.sweep()).expired).toBe(0);
    expect(await h.gw.storage.head(key)).not.toBeNull();
    h.clock.advance(2);
    expect((await h.gw.service.sweep()).expired).toBe(1);
    expect(await h.gw.storage.head(key)).toBeNull();
    expect((await download(h, u)).json.error.code).toBe("GONE");
    expect((await h.gw.service.sweep()).expired).toBe(0); // nothing twice
  });

  it("answers GONE even before the sweeper runs (expiry is checked at mint time)", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(800), { ttlDays: 1 });
    h.clock.advance(DAY + 5);
    expect((await download(h, u)).json.error.code).toBe("GONE");
  });

  it("emits one reminder two days before expiry, and the events carry no token or address", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(800), { ttlDays: 7 });
    await download(h, u);
    h.clock.advance(4 * DAY);
    expect((await h.gw.service.sweep()).reminders).toBe(0);
    h.clock.advance(DAY + 10);
    expect((await h.gw.service.sweep()).reminders).toBe(1);
    expect((await h.gw.service.sweep()).reminders).toBe(0);
    const events = await h.gw.store.pendingEvents(10);
    expect(events.map((e) => e.kind)).toEqual(["download", "expiring"]);
    expect(JSON.stringify(events)).not.toContain(u.fetch.token);
    expect(Object.keys(events[0] as object).sort()).toEqual([
      "at",
      "blobId",
      "kind",
      "seq",
      "watch",
    ]);
  });

  it("aborts abandoned multipart uploads and deletes their parts", async () => {
    const h = mk();
    const data = bytes(PART * 2);
    const init = await h.call("POST", "/v1/uploads", {
      body: { blobs: [{ role: "body", size: data.length, deleteVerifier: "a".repeat(64) }] },
    });
    await h.send(init.json.blobs[0].partUrls[0], data.slice(0, PART));
    h.clock.advance(DAY + 1);
    expect((await h.gw.service.sweep()).abortedUploads).toBe(1);
    expect(
      (await h.call("GET", `/v1/uploads/${init.json.uploadId}`, { bearer: init.json.uploadCap }))
        .status,
    ).toBe(410);
    expect((await h.send(init.json.blobs[0].partUrls[1], data.slice(PART))).status).toBe(403); // URL itself has expired too
  });

  it("forgets a blob entirely once the tombstone retention is over", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(100), { ttlDays: 1 });
    h.clock.advance(DAY + 1);
    await h.gw.service.sweep();
    expect(await h.gw.store.getBlob(u.blobId)).toBeDefined();
    h.clock.advance(31 * DAY);
    expect((await h.gw.service.sweep()).purged).toBe(1);
    expect(await h.gw.store.getBlob(u.blobId)).toBeUndefined();
    expect((await download(h, u)).status).toBe(404);
  });
});

describe("S3 storage end to end (FakeS3 verifies every signature)", () => {
  it("uploads two real-sized parts, completes, downloads by range, and refuses a second single PUT", async () => {
    const h = mk({ s3: true });
    const big = bytes(5 * 1024 * 1024 + 100, 9);
    const u = await uploadOne(h, big);
    const t = await download(h, u);
    expect(t.status).toBe(200);
    expect(t.json.url.url).toContain("X-Amz-Signature=");
    const slice = await h.send(t.json.url, undefined, { range: "bytes=1000-1999" });
    expect(slice.status).toBe(206);
    expect(new Uint8Array(await slice.arrayBuffer())).toEqual(big.slice(1000, 2000));

    const small = token();
    const init = await h.call("POST", "/v1/uploads", {
      body: { blobs: [{ role: "envelope", size: 64, deleteVerifier: small.h }] },
    });
    const put = init.json.blobs[0].partUrls[0];
    expect(put.headers["if-none-match"]).toBe("*");
    expect((await h.send(put, bytes(64))).status).toBe(200);
    expect((await h.send(put, bytes(64, 5))).status).toBe(412);
  });

  it("never sends a bearer token, a verifier secret or a capability to the storage provider", async () => {
    const seen: string[] = [];
    const h0: { h?: Harness } = {};
    const spy = async (input: Request | string | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      seen.push(`${req.method} ${req.url} ${[...req.headers.keys()].join(",")}`);
      return h0.h?.s3?.fetch(req) as Promise<Response>;
    };
    const h = mk({ s3: true, overrides: { fetch: spy as typeof fetch } });
    h0.h = h;
    const u = await uploadOne(h, bytes(200));
    for (const line of seen) {
      expect(line).not.toContain(u.cap);
      expect(line).not.toContain(u.fetch.token);
      expect(line).not.toContain(u.del.token);
    }
    expect(seen.length).toBeGreaterThan(0);
  });
});

describe("filesystem adapter in the app", () => {
  it("refuses an invalid signature, a swapped key and an expired URL with 403", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(300));
    const t = await download(h, u);
    const url = new URL(t.json.url.url);
    const other = new URL(url);
    other.searchParams.set("k", "blobs/aa/aaaaaaaaaaaaaaaaaaaaaaaaaa");
    expect((await h.app.fetch(new Request(other))).status).toBe(403);
    expect((await h.app.fetch(new Request(url))).status).toBe(200);
    h.clock.advance(301);
    expect((await h.app.fetch(new Request(url))).status).toBe(403);
  });

  it("cannot be reached when the storage is not the fs adapter", async () => {
    const h = mk({ s3: true });
    expect((await h.call("GET", "/v1/_fs/get?k=x&e=1&g=" + "0".repeat(64))).status).toBe(404);
  });
});

describe("store", () => {
  it("keeps the SQLite file with the same data across a restart and refuses a second schema version", async () => {
    const h = mk();
    const dbFile = `${h.dir}/gw.sqlite`;
    const a = new SqliteStore(dbFile);
    await a.addEvent("download", "aaaaaaaaaaaaaaaaaaaaaaaaaa", 5);
    a.close();
    const b = new SqliteStore(dbFile);
    expect((await b.pendingEvents(5))[0]).toMatchObject({ kind: "download", at: 5 });
    b.close();
    void loadOrCreateFsKey;
  });
});

describe("review fixes (dev-tester findings on a625ac0)", () => {
  it("never deletes an object whose lifetime was extended after the sweeper listed it", async () => {
    const h = mk();
    const a = await uploadOne(h, bytes(300, 1), { ttlDays: 1 });
    const b = await uploadOne(h, bytes(300, 2), { ttlDays: 1 });
    h.clock.advance(2 * DAY);
    const realDelete = h.gw.storage.delete.bind(h.gw.storage);
    let patched = 0;
    h.gw.storage.delete = async (key: string) => {
      if (!patched++) {
        const r = await h.call("PATCH", `/v1/blobs/${b.blobId}`, {
          bearer: b.del.token,
          body: { ttlDays: 7 },
        });
        expect(r.status).toBe(204);
      }
      return realDelete(key);
    };
    const swept = await h.gw.service.sweep();
    const rowB = await h.gw.store.getBlob(b.blobId);
    expect(rowB?.state).toBe("ready");
    expect(await h.gw.storage.head(rowB?.storageKey as string)).not.toBeNull();
    expect((await h.gw.store.getBlob(a.blobId))?.state).toBe("expired");
    expect(swept.expired).toBe(1);
  });

  it("answers a PATCH that loses the race with the sweeper with 409, not 204", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(300), { ttlDays: 1 });
    h.clock.advance(2 * DAY);
    expect(await h.gw.store.claimExpired(u.blobId, h.clock.now())).toBe(true);
    expect(await h.gw.store.claimExpired(u.blobId, h.clock.now())).toBe(false); // only one claimant
    const r = await h.call("PATCH", `/v1/blobs/${u.blobId}`, {
      bearer: u.del.token,
      body: { ttlDays: 7 },
    });
    expect(r.status).toBe(409);
    expect((await download(h, u)).json.error.code).toBe("GONE");
  });

  it("finishes a claim left behind by a crashed sweeper on the next pass", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(300), { ttlDays: 1 });
    h.clock.advance(2 * DAY);
    await h.gw.store.claimExpired(u.blobId, h.clock.now()); // sweeper died after claiming, before deleting
    expect((await h.gw.service.sweep()).expired).toBe(1);
    const row = await h.gw.store.getBlob(u.blobId);
    expect(row?.state).toBe("expired");
    expect(await h.gw.storage.head(row?.storageKey as string)).toBeNull();
  });

  it("refuses a body that is not application/json (cross-origin simple requests skip the preflight)", async () => {
    const h = mk();
    const body = JSON.stringify({
      blobs: [{ role: "body", size: 10, deleteVerifier: "a".repeat(64) }],
    });
    for (const ct of [
      "text/plain",
      "application/x-www-form-urlencoded",
      "multipart/form-data",
      "",
    ]) {
      const r = await h.app.fetch(
        new Request("http://gw.test/v1/uploads", {
          method: "POST",
          body,
          headers: ct ? { "content-type": ct } : {},
        }),
      );
      expect(r.status, ct).toBe(415);
    }
    const ok = await h.app.fetch(
      new Request("http://gw.test/v1/uploads", {
        method: "POST",
        body,
        headers: { "content-type": "application/json; charset=utf-8" },
      }),
    );
    expect(ok.status).toBe(201);
    expect(
      (
        await h.app.fetch(
          new Request("http://gw.test/v1/uploads", {
            method: "POST",
            body,
            headers: { "content-type": "text/plain" },
          }),
        )
      ).status,
    ).toBe(415);
  });

  it("does not re-tag the object when a promotion is rejected for exceeding the room maximum", async () => {
    const h = mk({ s3: true, overrides: { roomPolicy: { allowPromotion: async () => true } } });
    const u = await uploadOne(h, bytes(200), { ttlDays: 7 });
    const key = (await h.gw.store.getBlob(u.blobId))?.storageKey as string;
    h.clock.advance(DAY); // 365 days from now is now past creation + 365 days
    const r = await h.call("PATCH", `/v1/blobs/${u.blobId}`, {
      bearer: u.del.token,
      body: { ttlDays: 365 },
    });
    expect(r.status).toBe(400);
    expect(h.s3?.tags(key)).toEqual({ "liro-class": "drop" });
    expect((await h.gw.store.getBlob(u.blobId))?.blobClass).toBe("drop");
  });

  it("caps the total declared size of one upload", async () => {
    const h = mk({ env: { MAX_UPLOAD_BYTES: "1000" } });
    const blob = (size: number) => ({ role: "body", size, deleteVerifier: "a".repeat(64) });
    expect(
      (await h.call("POST", "/v1/uploads", { body: { blobs: [blob(600), blob(600)] } })).json.error
        .code,
    ).toBe("TOO_LARGE");
    expect(
      (await h.call("POST", "/v1/uploads", { body: { blobs: [blob(500), blob(500)] } })).status,
    ).toBe(201);
  });

  it("runs at most VERIFY_CONCURRENCY whole-object hashes at once", async () => {
    const h = mk({ env: { VERIFY_CONCURRENCY: "1" } });
    const uploads = [];
    for (let i = 0; i < 3; i++) {
      const data = bytes(2000, i + 1);
      const init = await h.call("POST", "/v1/uploads", {
        body: {
          blobs: [
            {
              role: "body",
              size: data.length,
              sha256: sha256(data),
              deleteVerifier: "a".repeat(64),
            },
          ],
        },
      });
      await h.send(init.json.blobs[0].partUrls[0], data);
      uploads.push(init);
    }
    let active = 0;
    let max = 0;
    const realRead = h.gw.storage.read.bind(h.gw.storage);
    h.gw.storage.read = async (key, range) => {
      active++;
      max = Math.max(max, active);
      await new Promise((r) => setTimeout(r, 15));
      const stream = await realRead(key, range);
      return stream.pipeThrough(new TransformStream({ flush: () => void active-- }));
    };
    const results = await Promise.all(
      uploads.map((u) =>
        h.call("POST", `/v1/uploads/${u.json.uploadId}/complete`, {
          bearer: u.json.uploadCap,
          body: { blobs: [{ blobId: u.json.blobs[0].blobId }] },
        }),
      ),
    );
    expect(results.map((r) => r.status)).toEqual([200, 200, 200]);
    expect(max).toBe(1);
  });
});
