import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256 } from "@noble/hashes/sha2.js";
import { afterEach, describe, expect, it } from "vitest";
import { parseConfig } from "../../gateway/src/config.js";
import { createGateway } from "../../gateway/src/gateway.js";
import { SqliteStore } from "../../gateway/src/store.js";
import { type GatewayClient, GatewayError, httpGateway } from "../src/client.js";
import { readBlob, startUpload } from "../src/flows.js";
import { mockGateway } from "../src/mock.js";
import { newToken, toHex } from "../src/tokens.js";
import { uploadBlob } from "../src/uploader.js";

const bytes = (n: number, seed = 1): Uint8Array => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + seed) & 255;
  return out;
};
const hexOf = (b: Uint8Array): string => toHex(sha256(b));
const code = async (p: Promise<unknown>): Promise<string> =>
  p.then(
    () => "ok",
    (e: GatewayError) => e.code,
  );

/** The real gateway service, reached through the real httpGateway client with no network. */
function realGateway(env: Record<string, string> = {}) {
  const dir = mkdtempSync(join(tmpdir(), "liro-client-"));
  const config = parseConfig({
    LIRO_PROFILE: "dev",
    DATA_DIR: dir,
    PUBLIC_BASE_URL: "http://gw.test",
    ALLOWED_ORIGINS: "http://app.test",
    PART_SIZE: String(64 * 1024),
    MAX_BLOB_BYTES: String(64 * 1024 * 1024),
    ANON_UPLOADS_PER_HOUR: "100000",
    ANON_OPEN_UPLOADS: "1000",
    PUBLIC_REQUESTS_PER_MINUTE: "1000000",
    ...env,
  });
  const gw = createGateway(config, {
    store: new SqliteStore(":memory:"),
    peerAddress: () => "198.51.100.7",
  });
  const f = ((input: string | URL | Request, init?: RequestInit) =>
    gw.app.fetch(input instanceof Request ? input : new Request(input, init))) as typeof fetch;
  return {
    gw,
    client: httpGateway("http://gw.test", f, f),
    cleanup: () => (gw.store.close(), rmSync(dir, { recursive: true, force: true })),
  };
}

const cleanups: (() => void)[] = [];
afterEach(() => {
  for (const c of cleanups.splice(0)) c();
});

async function putBlob(client: GatewayClient, data: Uint8Array, o: { limit?: number } = {}) {
  const link = newToken();
  const del = newToken();
  const init = await startUpload(client, {
    blobs: [
      {
        role: "body",
        size: data.length,
        sha256: hexOf(data),
        ...(o.limit ? { downloadLimit: o.limit } : {}),
        fetchVerifiers: [{ kind: "link", id: "k", h: link.h }],
        deleteVerifier: del.h,
      },
    ],
  });
  const b = init.blobs[0] as (typeof init.blobs)[number];
  return { init, b, link, del };
}

describe("against the real gateway service (conformance of the HTTP client)", () => {
  it("uploads from a part source, completes, reads back in ranges and checks the hash", async () => {
    const { client, cleanup } = realGateway();
    cleanups.push(cleanup);
    const data = bytes(64 * 1024 * 3 + 123, 5);
    const { init, b, link } = await putBlob(client, data);
    expect(b.mode).toBe("multipart");

    const asked: number[] = [];
    const up = await uploadBlob(
      client,
      init.uploadId,
      init.uploadCap,
      b,
      async (n, size) => {
        asked.push(n);
        return data.slice((n - 1) * b.partSize, (n - 1) * b.partSize + size);
      },
      { size: data.length },
    );
    expect(asked.sort()).toEqual([1, 2, 3, 4]); // every part was requested once, none held in advance
    const done = await client.completeUpload(init.uploadId, init.uploadCap, { blobs: [up] });
    expect(done.blobs[0]).toMatchObject({ state: "ready", size: data.length });

    const got: Uint8Array[] = [];
    await readBlob(client, b.blobId, data.length, {
      kind: "link",
      token: link.token,
      chunkBytes: 50_000,
      sha256: hexOf(data),
      onChunk: (c) => void got.push(c),
    });
    const all = new Uint8Array(data.length);
    let off = 0;
    for (const c of got) all.set(c, off), (off += c.length);
    expect(all).toEqual(data);
    expect(got.length).toBeGreaterThan(3);
  });

  it("fails the hash check on a blob that is not the expected one, and counts the download once", async () => {
    const { client, gw, cleanup } = realGateway();
    cleanups.push(cleanup);
    const data = bytes(5000, 2);
    const { init, b, link } = await putBlob(client, data, { limit: 1 });
    const up = await uploadBlob(client, init.uploadId, init.uploadCap, b, data);
    await client.completeUpload(init.uploadId, init.uploadCap, { blobs: [up] });
    const read = (sha256?: string) =>
      readBlob(client, b.blobId, data.length, {
        kind: "link",
        token: link.token,
        chunkBytes: 1000,
        ...(sha256 ? { sha256 } : {}),
      });
    expect(await code(read("0".repeat(64)))).toBe("HASH_MISMATCH");
    // five ranged requests inside one session: the single allowed download was used once, and a re-read in the same
    // session is not possible without the session id, so a second client is refused
    expect((await gw.store.getBlob(b.blobId))?.downloadsUsed).toBe(1);
    expect(await code(read())).toBe("DOWNLOAD_LIMIT_REACHED");
  });

  it("solves the gateway's proof of work and registers, resolves and fetches the envelope", async () => {
    const { client, cleanup } = realGateway({ POW_BITS: "6" });
    cleanups.push(cleanup);
    expect((await client.config()).powRequired).toBe(true);
    // without the solver the gateway refuses
    expect(
      await code(
        client.initUpload({ blobs: [{ role: "body", size: 10, deleteVerifier: "a".repeat(64) }] }),
      ),
    ).toBe("POW_REQUIRED");

    const envelope = bytes(400, 9);
    const body = bytes(3000, 8);
    const init = await startUpload(client, {
      blobs: [
        { role: "envelope", size: envelope.length, deleteVerifier: newToken().h },
        { role: "body", size: body.length, deleteVerifier: newToken().h },
      ],
    });
    const [e, bb] = init.blobs as [(typeof init.blobs)[number], (typeof init.blobs)[number]];
    const ups = [
      await uploadBlob(client, init.uploadId, init.uploadCap, e, envelope),
      await uploadBlob(client, init.uploadId, init.uploadCap, bb, body),
    ];
    await client.completeUpload(init.uploadId, init.uploadCap, { blobs: ups });

    const docId = "d".repeat(64);
    const manifestHash = hexOf(envelope);
    const reg = await client.registerDoc(docId, init.uploadCap, {
      roomId: "a".repeat(64),
      epoch: 0,
      manifestHash,
      envelopeBlobId: e.blobId,
      bodyBlobId: bb.blobId,
      sizePadded: body.length,
    });
    expect(reg.anchored).toBe(false);
    const res = await client.resolveDoc(docId);
    expect(res).toMatchObject({ anchored: false, current: 0, roomId: "a".repeat(64) });
    expect(await client.docBytes(docId, "envelope")).toEqual(envelope);
    expect(await code(client.docBytes(docId, "roster"))).toBe("NOT_FOUND");
    expect(await code(client.resolveDoc("e".repeat(64)))).toBe("NOT_FOUND");
  });

  it("surfaces the gateway's stable error codes and Retry-After", async () => {
    const { client, cleanup } = realGateway({ ANON_UPLOADS_PER_HOUR: "1" });
    cleanups.push(cleanup);
    const blob = { role: "body" as const, size: 10, deleteVerifier: "a".repeat(64) };
    await client.initUpload({ blobs: [blob] });
    const e = (await client.initUpload({ blobs: [blob] }).catch((x) => x)) as GatewayError;
    expect(e).toBeInstanceOf(GatewayError);
    expect(e).toMatchObject({ code: "QUOTA_EXCEEDED", status: 429 });
    expect(e.retryAfter).toBeGreaterThan(0);
  });
});

describe("part sources", () => {
  it("refuses a part of the wrong length and a source with no total size", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const init = await startUpload(gw, {
      blobs: [{ role: "body", size: 2500, deleteVerifier: newToken().h }],
    });
    const b = init.blobs[0] as (typeof init.blobs)[number];
    expect(
      await code(
        uploadBlob(gw, init.uploadId, init.uploadCap, b, async () => new Uint8Array(10), {
          size: 2500,
        }),
      ),
    ).toBe("BAD_REQUEST");
    expect(
      await code(
        uploadBlob(gw, init.uploadId, init.uploadCap, b, async (_n, s) => new Uint8Array(s)),
      ),
    ).toBe("BAD_REQUEST");
    const ok = await uploadBlob(
      gw,
      init.uploadId,
      init.uploadCap,
      b,
      async (_n, s) => new Uint8Array(s),
      { size: 2500 },
    );
    expect(ok.parts).toHaveLength(3);
  });
});

describe("proof of work flow", () => {
  it("is skipped when the gateway does not ask, solved when it does, and cancellable", async () => {
    const off = mockGateway({ config: { powRequired: false } });
    const seen: string[] = [];
    const hooked = mockGateway({
      config: { powRequired: false },
      hook: (op) => void seen.push(op),
    });
    await startUpload(off, { blobs: [{ role: "body", size: 10, deleteVerifier: newToken().h }] });
    await startUpload(hooked, {
      blobs: [{ role: "body", size: 10, deleteVerifier: newToken().h }],
    });
    expect(seen).not.toContain("pow");

    const on = mockGateway({ config: { powRequired: true } });
    const res = await startUpload(on, {
      blobs: [{ role: "body", size: 10, deleteVerifier: newToken().h }],
    });
    expect(res.uploadId).toBeTruthy();
    expect(
      await code(
        on.initUpload({ blobs: [{ role: "body", size: 10, deleteVerifier: newToken().h }] }),
      ),
    ).toBe("POW_REQUIRED");

    const ac = new AbortController();
    ac.abort();
    const hard = mockGateway({ config: { powRequired: true } });
    await expect(
      startUpload(
        hard,
        { blobs: [{ role: "body", size: 10, deleteVerifier: newToken().h }] },
        { signal: ac.signal },
      ),
    ).rejects.toMatchObject({ name: "AbortError" });
  });
});

describe("documents in the mock behave like the service", () => {
  it("has no first-writer-wins, shows the oldest candidate, anchors by chain hash and drops the rest", async () => {
    let t = 1_000;
    const gw = mockGateway({ now: () => t });
    const make = async (envBytes: Uint8Array) => {
      const init = await startUpload(gw, {
        blobs: [
          { role: "envelope", size: envBytes.length, deleteVerifier: newToken().h },
          { role: "body", size: 50, deleteVerifier: newToken().h },
        ],
      });
      const [e, b] = init.blobs as [(typeof init.blobs)[number], (typeof init.blobs)[number]];
      const ups = [
        await uploadBlob(gw, init.uploadId, init.uploadCap, e, envBytes),
        await uploadBlob(gw, init.uploadId, init.uploadCap, b, bytes(50)),
      ];
      await gw.completeUpload(init.uploadId, init.uploadCap, { blobs: ups });
      return { init, e, b };
    };
    const docId = "c".repeat(64);
    const reg = (x: Awaited<ReturnType<typeof make>>, hash: string) =>
      gw.registerDoc(docId, x.init.uploadCap, {
        roomId: "a".repeat(64),
        epoch: 0,
        manifestHash: hash,
        envelopeBlobId: x.e.blobId,
        bodyBlobId: x.b.blobId,
        sizePadded: 50,
      });
    const real = await make(bytes(100, 1));
    const junk = await make(bytes(100, 2));
    await reg(real, "1".repeat(64));
    t += 5;
    await reg(junk, "1".repeat(64)); // a stranger declares the same hash over other bytes: accepted, not first-wins
    expect((await gw.resolveDoc(docId)).epochs[0]?.envelopeBlobId).toBe(real.e.blobId); // the oldest is shown
    expect(
      await code(
        gw.registerDoc(docId, "wrong-cap", {
          roomId: "a".repeat(64),
          epoch: 0,
          manifestHash: "1".repeat(64),
          envelopeBlobId: real.e.blobId,
          bodyBlobId: real.b.blobId,
          sizePadded: 50,
        }),
      ),
    ).toBe("NOT_FOUND");
    gw.anchor(docId, 0, "1".repeat(64));
    const after = await gw.resolveDoc(docId);
    expect(after.anchored).toBe(true);
    expect(await gw.docBytes(docId, "envelope")).toEqual(bytes(100, 1));
    expect(await code(gw.resolveDoc("f".repeat(64)))).toBe("NOT_FOUND");
  });
});
