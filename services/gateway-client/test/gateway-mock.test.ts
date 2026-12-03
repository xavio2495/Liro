import { describe, expect, it } from "vitest";
import { GatewayError } from "../src/client.js";
import { startUpload } from "../src/flows.js";
import { mockGateway, toB64url, verifierHash } from "../src/mock.js";

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const code = async (p: Promise<unknown>) => {
  try {
    await p;
    return "no error";
  } catch (e) {
    return e instanceof GatewayError ? e.code : `other: ${String(e)}`;
  }
};

/** Upload `data` as one blob with small parts; returns what a sender holds afterwards. */
async function send(
  gw: ReturnType<typeof mockGateway>,
  data: Uint8Array,
  over: { downloadLimit?: number | null; ttlDays?: number; skipPart?: number } = {},
) {
  const link = rnd(32);
  const del = rnd(32);
  const init = await startUpload(gw, {
    blobs: [
      {
        role: "body",
        size: data.length,
        ...(over.ttlDays ? { ttlDays: over.ttlDays } : {}),
        ...(over.downloadLimit !== undefined ? { downloadLimit: over.downloadLimit } : {}),
        fetchVerifiers: [{ kind: "link", id: "l", h: await verifierHash(link) }],
        deleteVerifier: await verifierHash(del),
      },
    ],
  });
  const b = init.blobs[0]!;
  const etags: { partNumber: number; etag: string }[] = [];
  for (let n = 1; n <= b.partCount; n++) {
    if (n === over.skipPart) continue;
    const urls =
      n <= b.partUrls.length
        ? b.partUrls
        : (await gw.partUrls(init.uploadId, init.uploadCap, b.blobId, [n])).partUrls;
    const url = n <= b.partUrls.length ? urls[n - 1]! : urls[0]!;
    const bytes = data.slice((n - 1) * b.partSize, Math.min(data.length, n * b.partSize));
    etags.push({ partNumber: n, etag: await gw.putPart(url, bytes) });
  }
  return { init, b, link: toB64url(link), del: toB64url(del), etags };
}

describe("upload, complete and download round trip", () => {
  it("a multipart blob (several parts, a short last one) comes back byte for byte", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const data = rnd(3500);
    const s = await send(gw, data);
    expect(s.b.mode).toBe("multipart");
    expect(s.b.partCount).toBe(4);
    const done = await gw.completeUpload(s.init.uploadId, s.init.uploadCap, {
      blobs: [{ blobId: s.b.blobId, parts: s.etags }],
    });
    expect(done.blobs[0]).toMatchObject({ state: "ready", size: 3500 });
    const tok = await gw.mintToken(s.b.blobId, { kind: "link", token: s.link });
    expect(await gw.getBlob(tok.url)).toEqual(data);
    expect(await gw.getBlob(tok.url, { start: 1000, end: 1009 })).toEqual(data.slice(1000, 1010));
  });

  it("a blob no bigger than one part uses a single PUT", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const s = await send(gw, rnd(400));
    expect(s.b.mode).toBe("single");
    expect(s.b.partCount).toBe(1);
  });

  it("refuses a part of the wrong size, a bad ETag and an incomplete upload", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const data = rnd(2500);
    const init = await startUpload(gw, {
      blobs: [{ role: "body", size: 2500, deleteVerifier: "x" }],
    });
    const b = init.blobs[0]!;
    expect(await code(gw.putPart(b.partUrls[0]!, rnd(999)))).toBe("STORAGE_BAD_SIZE");
    await gw.putPart(b.partUrls[0]!, data.slice(0, 1000));
    expect(
      await code(
        gw.completeUpload(init.uploadId, init.uploadCap, { blobs: [{ blobId: b.blobId }] }),
      ),
    ).toBe("INCOMPLETE");
    await gw.putPart(b.partUrls[1]!, data.slice(1000, 2000));
    await gw.putPart(b.partUrls[2]!, data.slice(2000));
    expect(
      await code(
        gw.completeUpload(init.uploadId, init.uploadCap, {
          blobs: [{ blobId: b.blobId, parts: [{ partNumber: 1, etag: "nope" }] }],
        }),
      ),
    ).toBe("ETAG_MISMATCH");
  });

  it("a declared SHA-256 that does not match deletes the blob (HASH_MISMATCH)", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const init = await startUpload(gw, {
      blobs: [{ role: "body", size: 10, sha256: "00".repeat(32), deleteVerifier: "x" }],
    });
    await gw.putPart(init.blobs[0]!.partUrls[0]!, rnd(10));
    expect(
      await code(
        gw.completeUpload(init.uploadId, init.uploadCap, {
          blobs: [{ blobId: init.blobs[0]!.blobId }],
        }),
      ),
    ).toBe("HASH_MISMATCH");
    expect(gw.state.blobs.size).toBe(0);
  });
});

describe("resume after a closed tab", () => {
  it("uploadStatus lists the parts the storage holds, and the rest can be sent afterwards", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const data = rnd(3000);
    const s = await send(gw, data, { skipPart: 2 });
    const st = await gw.uploadStatus(s.init.uploadId, s.init.uploadCap);
    expect(st.blobs[0]!.parts.map((p) => p.partNumber)).toEqual([1, 3]);
    const [u] = (await gw.partUrls(s.init.uploadId, s.init.uploadCap, s.b.blobId, [2])).partUrls;
    const etag2 = await gw.putPart(u!, data.slice(1000, 2000));
    const done = await gw.completeUpload(s.init.uploadId, s.init.uploadCap, {
      blobs: [{ blobId: s.b.blobId, parts: [...s.etags, { partNumber: 2, etag: etag2 }] }],
    });
    expect(done.blobs[0]!.state).toBe("ready");
  });

  it("a wrong or foreign upload capability sees nothing", async () => {
    const gw = mockGateway();
    const s = await send(gw, rnd(10));
    expect(await code(gw.uploadStatus(s.init.uploadId, "wrong"))).toBe("NOT_FOUND");
  });
});

describe("download sessions, limits and the end of a share", () => {
  const ready = async (over: Parameters<typeof send>[2] = {}, now = { t: 1_800_000_000 }) => {
    const gw = mockGateway({ config: { partSize: 1000 }, now: () => now.t });
    const s = await send(gw, rnd(50), over);
    await gw.completeUpload(s.init.uploadId, s.init.uploadCap, { blobs: [{ blobId: s.b.blobId }] });
    return { gw, s, now };
  };

  it("the first mint starts a session and counts once; re-signs with the session are free", async () => {
    const { gw, s } = await ready({ downloadLimit: 1 });
    const a = await gw.mintToken(s.b.blobId, { kind: "link", token: s.link });
    expect(a.remainingDownloads).toBe(0);
    const again = await gw.mintToken(s.b.blobId, {
      kind: "link",
      token: s.link,
      session: a.session,
    });
    expect(again.session).toBe(a.session);
    expect(again.remainingDownloads).toBe(0);
  });

  it("a second visitor without the session is refused once the limit is used up", async () => {
    const { gw, s } = await ready({ downloadLimit: 1 });
    await gw.mintToken(s.b.blobId, { kind: "link", token: s.link });
    expect(await code(gw.mintToken(s.b.blobId, { kind: "link", token: s.link }))).toBe(
      "DOWNLOAD_LIMIT_REACHED",
    );
  });

  it("a session that has run out counts again", async () => {
    const { gw, s, now } = await ready({ downloadLimit: 2, ttlDays: 7 });
    const a = await gw.mintToken(s.b.blobId, { kind: "link", token: s.link });
    now.t += 2 * 86_400; // past the 24 h session, before the blob expires
    const b = await gw.mintToken(s.b.blobId, { kind: "link", token: s.link, session: a.session });
    expect(b.session).not.toBe(a.session);
    expect(b.remainingDownloads).toBe(0);
  });

  it("an unknown blob and a wrong token look identical (no oracle)", async () => {
    const { gw, s } = await ready();
    expect(await code(gw.mintToken(s.b.blobId, { kind: "link", token: toB64url(rnd(32)) }))).toBe(
      "NOT_FOUND",
    );
    expect(await code(gw.mintToken("nope", { kind: "link", token: s.link }))).toBe("NOT_FOUND");
    expect(await code(gw.mintToken(s.b.blobId, { kind: "member", token: s.link }))).toBe(
      "NOT_FOUND",
    );
  });

  it("withdrawing, deleting and expiring all end in GONE for a holder of the right token", async () => {
    const w = await ready();
    await w.gw.patchBlob(w.s.b.blobId, w.s.del, { withdraw: true });
    expect(await code(w.gw.mintToken(w.s.b.blobId, { kind: "link", token: w.s.link }))).toBe(
      "GONE",
    );

    const d = await ready();
    await d.gw.deleteBlob(d.s.b.blobId, d.s.del);
    expect(await code(d.gw.mintToken(d.s.b.blobId, { kind: "link", token: d.s.link }))).toBe(
      "GONE",
    );

    const e = await ready({ ttlDays: 1 });
    e.now.t += 2 * 86_400;
    expect(await code(e.gw.mintToken(e.s.b.blobId, { kind: "link", token: e.s.link }))).toBe(
      "GONE",
    );
  });

  it("only the delete token can change or remove a blob", async () => {
    const { gw, s } = await ready();
    expect(await code(gw.deleteBlob(s.b.blobId, toB64url(rnd(32))))).toBe("NOT_FOUND");
    expect(await code(gw.patchBlob(s.b.blobId, s.link, { withdraw: true }))).toBe("NOT_FOUND");
  });

  it("a presigned URL stops working after its five minutes", async () => {
    const { gw, s, now } = await ready();
    const t = await gw.mintToken(s.b.blobId, { kind: "link", token: s.link });
    now.t += 301;
    expect(await code(gw.getBlob(t.url))).toBe("STORAGE_EXPIRED");
  });

  it("extending the time to live moves the expiry", async () => {
    const { gw, s, now } = await ready({ ttlDays: 1 });
    await gw.patchBlob(s.b.blobId, s.del, { ttlDays: 30 });
    now.t += 2 * 86_400;
    expect((await gw.mintToken(s.b.blobId, { kind: "link", token: s.link })).blobExpiresAt).toBe(
      1_800_000_000 + 2 * 86_400 - 2 * 86_400 + 30 * 86_400,
    );
  });
});

describe("init validation and failure injection", () => {
  it("refuses a blob over the cap, a bad ttl and an empty request", async () => {
    const gw = mockGateway({ config: { maxBlobBytes: 100 } });
    expect(
      await code(startUpload(gw, { blobs: [{ role: "body", size: 101, deleteVerifier: "x" }] })),
    ).toBe("TOO_LARGE");
    expect(
      await code(
        startUpload(gw, { blobs: [{ role: "body", size: 5, ttlDays: 2, deleteVerifier: "x" }] }),
      ),
    ).toBe("BAD_REQUEST");
    expect(await code(startUpload(gw, { blobs: [] }))).toBe("BAD_REQUEST");
  });

  it("the hook can add failures: an unreachable service surfaces as the error the page will show", async () => {
    const gw = mockGateway({
      hook: (op) => {
        if (op === "initUpload")
          throw new GatewayError("UNAVAILABLE", "service unavailable", 503, 30);
      },
    });
    const e = await startUpload(gw, {
      blobs: [{ role: "body", size: 1, deleteVerifier: "x" }],
    }).catch((x) => x as GatewayError);
    expect(e).toBeInstanceOf(GatewayError);
    expect(e).toMatchObject({ code: "UNAVAILABLE", status: 503, retryAfter: 30 });
  });
});

describe("behaviours confirmed against the real service", () => {
  it("a token for a blob that is not ready yet is a 409 CONFLICT, not a 404", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const s = await send(gw, rnd(50));
    expect(await code(gw.mintToken(s.b.blobId, { kind: "link", token: s.link }))).toBe("CONFLICT");
  });

  it("the single-request PUT is write-once: a repeat is ALREADY_UPLOADED and the upload still completes", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const s = await send(gw, rnd(50));
    expect(await code(gw.putPart(s.b.partUrls[0]!, rnd(50)))).toBe("ALREADY_UPLOADED");
    const done = await gw.completeUpload(s.init.uploadId, s.init.uploadCap, {
      blobs: [{ blobId: s.b.blobId }],
    });
    expect(done.blobs[0]!.state).toBe("ready");
  });

  it("a single-request URL lives 10 minutes and can be re-signed through the parts call", async () => {
    const t = { v: 1_800_000_000 };
    const gw = mockGateway({ config: { partSize: 1000 }, now: () => t.v });
    const init = await startUpload(gw, {
      blobs: [{ role: "body", size: 20, deleteVerifier: "x" }],
    });
    const b = init.blobs[0]!;
    expect(b.partUrls[0]!.expiresAt - t.v).toBe(600);
    t.v += 601;
    expect(await code(gw.putPart(b.partUrls[0]!, rnd(20)))).toBe("STORAGE_EXPIRED");
    const [fresh] = (await gw.partUrls(init.uploadId, init.uploadCap, b.blobId, [1])).partUrls;
    await gw.putPart(fresh!, rnd(20));
  });

  it("a large blob is verifying after complete (202 in HTTP), a 409 for downloads until it settles", async () => {
    const gw = mockGateway({ config: { partSize: 1000 }, verifyAbove: 2000 });
    const s = await send(gw, rnd(3000));
    const done = await gw.completeUpload(s.init.uploadId, s.init.uploadCap, {
      blobs: [{ blobId: s.b.blobId, parts: s.etags }],
    });
    expect(done.blobs[0]!.state).toBe("verifying");
    expect((await gw.uploadStatus(s.init.uploadId, s.init.uploadCap)).blobs[0]!.state).toBe(
      "verifying",
    );
    expect(await code(gw.mintToken(s.b.blobId, { kind: "link", token: s.link }))).toBe("CONFLICT");
    gw.settle();
    expect((await gw.mintToken(s.b.blobId, { kind: "link", token: s.link })).session).toBeTruthy();
  });

  it("changing a blob that expired while you were editing it is a 409 CONFLICT; delete stays idempotent", async () => {
    const t = { v: 1_800_000_000 };
    const gw = mockGateway({ config: { partSize: 1000 }, now: () => t.v });
    const s = await send(gw, rnd(50), { ttlDays: 1 });
    await gw.completeUpload(s.init.uploadId, s.init.uploadCap, { blobs: [{ blobId: s.b.blobId }] });
    t.v += 2 * 86_400;
    expect(await code(gw.patchBlob(s.b.blobId, s.del, { ttlDays: 30 }))).toBe("CONFLICT");
    await gw.deleteBlob(s.b.blobId, s.del);
    await gw.deleteBlob(s.b.blobId, s.del);
  });
});
