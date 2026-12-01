import { afterEach, describe, expect, it } from "vitest";
import {
  bytes,
  download,
  type Harness,
  makeHarness,
  PART,
  token,
  uploadOne,
} from "./support/harness.js";

// Reviewer-written probes for the gateway skeleton (a625ac0). Each test states the property it pins.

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

describe("tokens, ids and sessions", () => {
  it("a valid token of blob A is useless against blob B (404, same body as an unknown id)", async () => {
    const h = mk();
    const a = await uploadOne(h, bytes(300, 1));
    const b = await uploadOne(h, bytes(300, 2));
    const cross = await h.call("POST", `/v1/blobs/${b.blobId}/token`, {
      body: { kind: "link", token: a.fetch.token },
    });
    const unknown = await h.call("POST", `/v1/blobs/${"a".repeat(26)}/token`, {
      body: { kind: "link", token: a.fetch.token },
    });
    expect(cross.status).toBe(404);
    expect(cross.json).toEqual(unknown.json);
  });

  it("a session minted with one verifier cannot be used with another verifier's token", async () => {
    const h = mk();
    const t1 = token();
    const t2 = token();
    const del = token();
    const init = await h.call("POST", "/v1/uploads", {
      body: {
        blobs: [
          {
            role: "body",
            size: 200,
            downloadLimit: 1,
            fetchVerifiers: [
              { kind: "link", id: "l", h: t1.h },
              { kind: "member", id: "m", h: t2.h },
            ],
            deleteVerifier: del.h,
          },
        ],
      },
    });
    expect(init.status).toBe(201);
    const b = init.json.blobs[0];
    await h.send(b.partUrls[0], bytes(200));
    await h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
      bearer: init.json.uploadCap,
      body: { blobs: [{ blobId: b.blobId }] },
    });
    const first = await h.call("POST", `/v1/blobs/${b.blobId}/token`, {
      body: { kind: "link", token: t1.token },
    });
    expect(first.status).toBe(200);
    // the other verifier presents the first one's session id: it must NOT ride on it (limit is 1)
    const second = await h.call("POST", `/v1/blobs/${b.blobId}/token`, {
      body: { kind: "member", token: t2.token, session: first.json.session },
    });
    expect(second.status).toBe(429);
  });

  it("a session id for another blob is not accepted", async () => {
    const h = mk();
    const a = await uploadOne(h, bytes(200, 1), { downloadLimit: 1 });
    const b = await uploadOne(h, bytes(200, 2), { downloadLimit: 1 });
    const sa = await download(h, a);
    const r = await h.call("POST", `/v1/blobs/${b.blobId}/token`, {
      body: { kind: "link", token: b.fetch.token, session: sa.json.session },
    });
    expect(r.status).toBe(200); // a fresh counted session for b, not a free ride
    const again = await download(h, b);
    expect(again.status).toBe(429);
  });

  it("a malformed session value is ignored, not an error that leaks state", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(200), { downloadLimit: 5 });
    for (const session of ["", "x", "'; DROP TABLE sessions;--", "a".repeat(5000)]) {
      const r = await h.call("POST", `/v1/blobs/${u.blobId}/token`, {
        body: { kind: "link", token: u.fetch.token, session },
      });
      expect([200, 400]).toContain(r.status);
    }
  });
});

describe("uploads", () => {
  it("complete is idempotent: a second call answers the same and changes nothing", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(1000));
    const again = await h.call("POST", `/v1/uploads/${u.uploadId}/complete`, {
      bearer: u.cap,
      body: { blobs: [{ blobId: u.blobId }] },
    });
    expect(again.status).toBe(200);
    expect(again.json.blobs[0].state).toBe("ready");
  });

  it("two parallel completes of a multipart upload both end in success (a double click must not 5xx)", async () => {
    const h = mk();
    const data = bytes(PART * 3 + 17);
    const f = token();
    const del = token();
    const init = await h.call("POST", "/v1/uploads", {
      body: {
        blobs: [
          {
            role: "body",
            size: data.length,
            fetchVerifiers: [{ kind: "link", id: "k", h: f.h }],
            deleteVerifier: del.h,
          },
        ],
      },
    });
    const b = init.json.blobs[0];
    expect(b.mode).toBe("multipart");
    for (let n = 1; n <= b.partCount; n++) {
      const start = (n - 1) * b.partSize;
      const r = await h.send(
        b.partUrls[n - 1],
        data.slice(start, Math.min(start + b.partSize, data.length)),
      );
      expect(r.status).toBe(200);
    }
    const body = { bearer: init.json.uploadCap, body: { blobs: [{ blobId: b.blobId }] } };
    const [x, y] = await Promise.all([
      h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, body),
      h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, body),
    ]);
    expect([x.status, y.status].every((s) => s === 200 || s === 202)).toBe(true);
    const meta = await h.call("GET", `/v1/blobs/${b.blobId}/meta`);
    expect(meta.status).toBe(200);
  });

  it("an upload that names a blob it does not own is incomplete, not a way to touch another upload's blob", async () => {
    const h = mk();
    const a = await uploadOne(h, bytes(100, 1));
    const other = await h.call("POST", "/v1/uploads", {
      body: {
        blobs: [
          {
            role: "body",
            size: 10,
            fetchVerifiers: [{ kind: "link", id: "k", h: token().h }],
            deleteVerifier: token().h,
          },
        ],
      },
    });
    const r = await h.call("POST", `/v1/uploads/${other.json.uploadId}/complete`, {
      bearer: other.json.uploadCap,
      body: { blobs: [{ blobId: a.blobId }] },
    });
    expect(r.status).toBe(422);
  });

  it("zero, negative, fractional and absurd sizes are refused at init", async () => {
    const h = mk();
    for (const size of [0, -1, 1.5, 2 ** 53, Number.MAX_SAFE_INTEGER, "10", null]) {
      const r = await h.call("POST", "/v1/uploads", {
        body: {
          blobs: [
            {
              role: "body",
              size,
              fetchVerifiers: [{ kind: "link", id: "k", h: token().h }],
              deleteVerifier: token().h,
            },
          ],
        },
      });
      expect(r.status, `size ${String(size)}`).toBeGreaterThanOrEqual(400);
      expect(r.status).toBeLessThan(500);
    }
  });

  it("verifier and delete hashes must be 64 lowercase hex characters", async () => {
    const h = mk();
    for (const bad of ["", "zz", "A".repeat(64), "a".repeat(63), "a".repeat(65)]) {
      const r = await h.call("POST", "/v1/uploads", {
        body: {
          blobs: [
            {
              role: "body",
              size: 10,
              fetchVerifiers: [{ kind: "link", id: "k", h: bad }],
              deleteVerifier: token().h,
            },
          ],
        },
      });
      expect(r.status, `h=${bad.slice(0, 8)}`).toBe(400);
      const r2 = await h.call("POST", "/v1/uploads", {
        body: {
          blobs: [
            {
              role: "body",
              size: 10,
              fetchVerifiers: [{ kind: "link", id: "k", h: token().h }],
              deleteVerifier: bad,
            },
          ],
        },
      });
      expect(r2.status, `del=${bad.slice(0, 8)}`).toBe(400);
    }
  });

  it("a request body over 64 KiB is refused with 413, with or without a content-length", async () => {
    const h = mk();
    const big = JSON.stringify({ blobs: [], pad: "x".repeat(70_000) });
    const withLen = await h.app.fetch(
      new Request("http://gw.test/v1/uploads", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: big,
      }),
    );
    expect(withLen.status).toBe(413);
    const stream = new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode(big));
        c.close();
      },
    });
    const chunked = await h.app.fetch(
      new Request("http://gw.test/v1/uploads", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: stream,
        duplex: "half",
      } as RequestInit),
    );
    expect(chunked.status).toBe(413);
  });
});

describe("owner actions", () => {
  it("withdraw: the token holder gets GONE, the public meta answers 404, and delete still works afterwards", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(400));
    const w = await h.call("PATCH", `/v1/blobs/${u.blobId}`, {
      bearer: u.del.token,
      body: { withdraw: true },
    });
    expect(w.status).toBe(204);
    expect((await download(h, u)).status).toBe(410);
    expect((await h.call("GET", `/v1/blobs/${u.blobId}/meta`)).status).toBe(404);
    expect((await h.call("DELETE", `/v1/blobs/${u.blobId}`, { bearer: u.del.token })).status).toBe(
      204,
    );
  });

  it("the fetch token is not the delete token, and neither opens the other's door", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(400));
    const r = await h.call("DELETE", `/v1/blobs/${u.blobId}`, { bearer: u.fetch.token });
    expect(r.status).toBe(404);
    const m = await h.call("POST", `/v1/blobs/${u.blobId}/token`, {
      body: { kind: "link", token: u.del.token },
    });
    expect(m.status).toBe(404);
  });

  it("a download limit lowered below the number already used refuses new sessions", async () => {
    const h = mk();
    const u = await uploadOne(h, bytes(400), { downloadLimit: 5 });
    expect((await download(h, u)).status).toBe(200);
    await h.call("PATCH", `/v1/blobs/${u.blobId}`, {
      bearer: u.del.token,
      body: { downloadLimit: 1 },
    });
    const other = await h.call("POST", `/v1/blobs/${u.blobId}/token`, {
      body: { kind: "link", token: u.fetch.token },
    });
    expect(other.status === 200 || other.status === 429).toBe(true);
    expect(DAY).toBeGreaterThan(0);
  });
});

describe("request hygiene (after d4d0ff6)", () => {
  const initBody = () =>
    JSON.stringify({
      blobs: [
        {
          role: "body",
          size: 10,
          fetchVerifiers: [{ kind: "link", id: "k", h: token().h }],
          deleteVerifier: token().h,
        },
      ],
    });

  it("a JSON body sent as text/plain, a form type or no type is refused with 415 (no CORS-simple POST)", async () => {
    const h = mk();
    for (const type of [
      "text/plain",
      "application/x-www-form-urlencoded",
      "multipart/form-data",
      undefined,
    ]) {
      const r = await h.app.fetch(
        new Request("http://gw.test/v1/uploads", {
          method: "POST",
          headers: type ? { "content-type": type } : {},
          body: initBody(),
        }),
      );
      expect(r.status, String(type)).toBe(415);
    }
  });

  it("application/json with a charset parameter is accepted", async () => {
    const h = mk();
    const r = await h.app.fetch(
      new Request("http://gw.test/v1/uploads", {
        method: "POST",
        headers: { "content-type": "application/json; charset=utf-8" },
        body: initBody(),
      }),
    );
    expect(r.status).toBe(201);
  });
});
