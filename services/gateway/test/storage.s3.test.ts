import { describe, expect, it } from "vitest";
import { ManualClock } from "../src/clock.js";
import { randomId } from "../src/crypto.js";
import { S3Storage } from "../src/storage/s3.js";
import { keyFor } from "../src/storage/types.js";
import { runStorageContract } from "./storage.contract.js";
import { FakeS3 } from "./support/fake-s3.js";
import { bytes, T0 } from "./support/harness.js";

const creds = {
  accessKeyId: "AKIATEST",
  secretAccessKey: "secret",
  region: "eu-test-1",
  bucket: "liro",
};

function rig(minPartSize: number, pathStyle = true) {
  const clock = new ManualClock(T0);
  const fake = new FakeS3({ ...creds, clock, minPartSize });
  const storage = new S3Storage({
    ...creds,
    endpoint: "http://s3.test",
    pathStyle,
    clock,
    fetch: fake.fetch as typeof fetch,
  });
  return { clock, fake, storage };
}

runStorageContract("s3 (FakeS3, signatures verified)", () => {
  const { clock, fake, storage } = rig(2048);
  return {
    storage,
    clock,
    part: 2048,
    send: (req, body, extra = {}) => {
      const headers = new Headers({ ...req.headers, ...extra });
      if (body && !headers.has("content-length"))
        headers.set("content-length", String(body.length));
      return fake.fetch(new Request(req.url, { method: req.method, headers, body: body as never }));
    },
    cleanup: () => {},
  };
});

describe("S3 adapter specifics", () => {
  it("tags objects with their lifecycle class and re-tags them", async () => {
    const { fake, storage } = rig(2048);
    const key = keyFor(randomId());
    const put = await storage.presignPut(key, { size: 10, ttlSeconds: 600, blobClass: "drop" });
    expect(put.headers["x-amz-tagging"]).toBe("liro-class=drop");
    expect(put.headers["if-none-match"]).toBe("*");
    expect(put.headers["content-length"]).toBeUndefined(); // browsers set it themselves; it is still signed
    const headers = new Headers({ ...put.headers, "content-length": "10" });
    expect(
      (await fake.fetch(new Request(put.url, { method: "PUT", headers, body: bytes(10) }))).status,
    ).toBe(200);
    expect(fake.tags(key)).toEqual({ "liro-class": "drop" });

    await storage.retag(key, "room");
    expect(fake.tags(key)).toEqual({ "liro-class": "room" });
  });

  it("tags multipart uploads at creation", async () => {
    const { fake, storage } = rig(2048);
    const key = keyFor(randomId());
    const { providerUploadId } = await storage.createMultipart(key, {
      size: 5000,
      blobClass: "drop",
    });
    const send = (u: string, b: Uint8Array) =>
      fake.fetch(
        new Request(u, {
          method: "PUT",
          headers: { "content-length": String(b.length) },
          body: b as never,
        }),
      );
    const p1 = await storage.presignPart(key, providerUploadId, 1, {
      size: 2048,
      ttlSeconds: 3600,
    });
    const p2 = await storage.presignPart(key, providerUploadId, 2, { size: 100, ttlSeconds: 3600 });
    await send(p1.url, bytes(2048));
    await send(p2.url, bytes(100));
    const parts = await storage.listParts(key, providerUploadId);
    await storage.completeMultipart(key, providerUploadId, parts);
    expect(fake.tags(key)).toEqual({ "liro-class": "drop" });
  });

  it("enforces S3's minimum part size on a non-final part", async () => {
    const { fake, storage } = rig(5 * 1024 * 1024);
    const key = keyFor(randomId());
    const { providerUploadId } = await storage.createMultipart(key, {
      size: 2200,
      blobClass: "drop",
    });
    for (const [n, size] of [
      [1, 2000],
      [2, 200],
    ] as const) {
      const u = await storage.presignPart(key, providerUploadId, n, { size, ttlSeconds: 3600 });
      await fake.fetch(
        new Request(u.url, {
          method: "PUT",
          headers: { "content-length": String(size) },
          body: bytes(size) as never,
        }),
      );
    }
    const parts = await storage.listParts(key, providerUploadId);
    await expect(storage.completeMultipart(key, providerUploadId, parts)).rejects.toMatchObject({
      code: "UPLOAD_INCOMPLETE",
    });
  });

  it("works with virtual-host style URLs and signs the bucket host", async () => {
    const clock = new ManualClock(T0);
    const storage = new S3Storage({
      ...creds,
      endpoint: "https://s3.test",
      pathStyle: false,
      clock,
    });
    const get = await storage.presignGet(keyFor(randomId()), { ttlSeconds: 300 });
    expect(new URL(get.url).host).toBe("liro.s3.test");
    expect(get.url).toContain("X-Amz-Signature=");
    expect(get.url).toContain("X-Amz-Expires=300");
    expect(get.expiresAt).toBe(T0 + 300);
  });

  it("maps provider failures to UNAVAILABLE without leaking the provider's body", async () => {
    const clock = new ManualClock(T0);
    const storage = new S3Storage({
      ...creds,
      endpoint: "http://s3.test",
      pathStyle: true,
      clock,
      fetch: (async () =>
        new Response("<Error><Message>secret-bucket-detail</Message></Error>", {
          status: 500,
        })) as typeof fetch,
    });
    const err = await storage.head(keyFor(randomId())).catch((e) => e);
    expect(err).toMatchObject({ code: "UNAVAILABLE" });
    expect(String(err.message)).not.toContain("secret-bucket-detail");
  });
});
