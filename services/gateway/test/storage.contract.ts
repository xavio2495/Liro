// One suite, run against every BlobStorage adapter. A behaviour listed here is a behaviour the gateway relies on.
import { describe, expect, it } from "vitest";
import type { PresignedRequest } from "../src/api.js";
import type { ManualClock } from "../src/clock.js";
import { randomId } from "../src/crypto.js";
import { ApiError } from "../src/errors.js";
import { type BlobStorage, keyFor } from "../src/storage/types.js";
import { bytes } from "./support/harness.js";

export interface StorageRig {
  storage: BlobStorage;
  clock: ManualClock;
  send(req: PresignedRequest, body?: Uint8Array, extra?: Record<string, string>): Promise<Response>;
  /** Smallest part this rig's multipart accepts for non-final parts. */
  part: number;
  cleanup(): void;
}

const newKey = (): string => keyFor(randomId());
const text = async (r: Response): Promise<Uint8Array> => new Uint8Array(await r.arrayBuffer());

export function runStorageContract(name: string, make: () => StorageRig): void {
  describe(`BlobStorage contract: ${name}`, () => {
    const withRig = async (fn: (rig: StorageRig) => Promise<void>) => {
      const rig = make();
      try {
        await fn(rig);
      } finally {
        rig.cleanup();
      }
    };

    it("stores a single object through a presigned PUT, reads it back whole and by range", () =>
      withRig(async ({ storage, send }) => {
        const key = newKey();
        const data = bytes(3000);
        const put = await storage.presignPut(key, {
          size: data.length,
          ttlSeconds: 600,
          blobClass: "drop",
        });
        const stored = await send(put, data);
        expect(stored.status).toBe(200);
        expect(
          stored.headers.get("etag"),
          "a single PUT answers with an ETag, like S3",
        ).toBeTruthy();
        expect(await storage.head(key)).toEqual({ size: 3000 });

        const get = await storage.presignGet(key, { ttlSeconds: 300 });
        const whole = await send(get);
        expect(whole.status).toBe(200);
        expect(await text(whole)).toEqual(data);

        const part = await send(get, undefined, { range: "bytes=100-199" });
        expect(part.status).toBe(206);
        expect(await text(part)).toEqual(data.slice(100, 200));

        const srv = await storage.read(key, { start: 10, end: 19 });
        expect(new Uint8Array(await new Response(srv).arrayBuffer())).toEqual(data.slice(10, 20));
      }));

    it("is write-once: a second PUT does not replace the object", () =>
      withRig(async ({ storage, send }) => {
        const key = newKey();
        const a = bytes(500, 1);
        const b = bytes(500, 2);
        const put = await storage.presignPut(key, {
          size: 500,
          ttlSeconds: 600,
          blobClass: "drop",
        });
        expect((await send(put, a)).status).toBe(200);
        const again = await send(put, b);
        expect([409, 412]).toContain(again.status);
        const get = await storage.presignGet(key, { ttlSeconds: 300 });
        expect(await text(await send(get))).toEqual(a);
      }));

    it("refuses a body that does not match the signed size, and leaves nothing behind", () =>
      withRig(async ({ storage, send }) => {
        const key = newKey();
        const put = await storage.presignPut(key, {
          size: 1000,
          ttlSeconds: 600,
          blobClass: "drop",
        });
        const res = await send(put, bytes(999), { "content-length": "999" });
        expect(res.status).toBeGreaterThanOrEqual(400);
        expect(await storage.head(key)).toBeNull();
      }));

    it("rejects a tampered or expired presigned URL", () =>
      withRig(async ({ storage, send, clock }) => {
        const key = newKey();
        const put = await storage.presignPut(key, { size: 100, ttlSeconds: 60, blobClass: "drop" });
        const tampered = {
          ...put,
          url: put.url.replace(
            /(g|X-Amz-Signature)=([0-9a-f])/,
            (_m, k, c) => `${k}=${c === "0" ? "1" : "0"}`,
          ),
        };
        expect((await send(tampered, bytes(100))).status).toBeGreaterThanOrEqual(400);
        clock.advance(61);
        expect((await send(put, bytes(100))).status).toBeGreaterThanOrEqual(400);
        expect(await storage.head(key)).toBeNull();
      }));

    it("uploads multipart parts out of order, lists them for resume, and completes", () =>
      withRig(async ({ storage, send, part }) => {
        const key = newKey();
        const p1 = bytes(part, 1);
        const p2 = bytes(part, 2);
        const p3 = bytes(777, 3);
        const { providerUploadId: uid } = await storage.createMultipart(key, {
          size: p1.length + p2.length + p3.length,
          blobClass: "drop",
        });
        const url = (n: number, size: number) =>
          storage.presignPart(key, uid, n, { size, ttlSeconds: 3600 });

        expect((await send(await url(3, p3.length), p3)).status).toBe(200);
        expect((await send(await url(1, p1.length), p1)).status).toBe(200);
        const resumed = await storage.listParts(key, uid);
        expect(resumed.map((p) => [p.partNumber, p.size])).toEqual([
          [1, p1.length],
          [3, p3.length],
        ]);

        expect((await send(await url(2, p2.length), p2)).status).toBe(200);
        const all = await storage.listParts(key, uid);
        expect(all).toHaveLength(3);
        expect(await storage.head(key)).toBeNull(); // invisible until completed

        const done = await storage.completeMultipart(
          key,
          uid,
          all.map((p) => ({ partNumber: p.partNumber, etag: p.etag })),
        );
        expect(done.size).toBe(p1.length + p2.length + p3.length);
        const body = new Uint8Array(await new Response(await storage.read(key)).arrayBuffer());
        expect(body).toEqual(new Uint8Array([...p1, ...p2, ...p3]));
      }));

    it("refuses to complete with a missing part or a wrong ETag", () =>
      withRig(async ({ storage, send, part }) => {
        const key = newKey();
        const p1 = bytes(part, 1);
        const p2 = bytes(10, 2);
        const { providerUploadId: uid } = await storage.createMultipart(key, {
          size: p1.length + p2.length,
          blobClass: "drop",
        });
        await send(
          await storage.presignPart(key, uid, 1, { size: p1.length, ttlSeconds: 3600 }),
          p1,
        );
        const have = await storage.listParts(key, uid);
        const first = have[0] as { partNumber: number; etag: string };

        await expect(
          storage.completeMultipart(key, uid, [first, { partNumber: 2, etag: "x" }]),
        ).rejects.toMatchObject({ code: "UPLOAD_INCOMPLETE" });
        await expect(
          storage.completeMultipart(key, uid, [{ partNumber: 1, etag: "deadbeef" }]),
        ).rejects.toMatchObject({ code: "UPLOAD_INCOMPLETE" });
        expect(await storage.head(key)).toBeNull();
      }));

    it("aborts a multipart upload and delete is idempotent", () =>
      withRig(async ({ storage, send, part }) => {
        const key = newKey();
        const { providerUploadId: uid } = await storage.createMultipart(key, {
          size: part * 2,
          blobClass: "drop",
        });
        await send(
          await storage.presignPart(key, uid, 1, { size: part, ttlSeconds: 3600 }),
          bytes(part),
        );
        await storage.abortMultipart(key, uid);
        expect(await storage.listParts(key, uid)).toEqual([]);
        await storage.abortMultipart(key, uid); // again: no error

        const k2 = newKey();
        const put = await storage.presignPut(k2, { size: 10, ttlSeconds: 600, blobClass: "drop" });
        await send(put, bytes(10));
        await storage.delete(k2);
        await storage.delete(k2);
        expect(await storage.head(k2)).toBeNull();
      }));

    it("refuses keys that are not blob keys", () =>
      withRig(async ({ storage }) => {
        for (const bad of ["../etc/passwd", "blobs/ab/../../x", "blobs/zz/short", ""]) {
          await expect(storage.head(bad)).rejects.toBeInstanceOf(ApiError);
        }
      }));
  });
}
