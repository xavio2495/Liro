import { ManualClock, randomId } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { customTimeFor, LIFE_DAYS, S3Storage } from "../src/storage/s3.js";
import { keyFor } from "../src/storage/types.js";
import { T0 } from "./support/harness.js";

type Seen = { method: string; url: string; headers: Headers; body: string };

function rig(answer: (s: Seen) => Response = () => new Response("", { status: 200 })) {
  const clock = new ManualClock(T0);
  const seen: Seen[] = [];
  const fetchImpl = (async (input: Request | string | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(input, init);
    const s = { method: req.method, url: req.url, headers: req.headers, body: await req.text() };
    seen.push(s);
    return answer(s);
  }) as typeof fetch;
  const storage = new S3Storage({
    endpoint: "https://storage.googleapis.com",
    region: "auto",
    bucket: "liro-test",
    accessKeyId: "GOOGHMAC",
    secretAccessKey: "secret",
    pathStyle: true,
    clock,
    fetch: fetchImpl,
    flavor: "gcs",
    gcsToken: async () => "tok-123",
  });
  return { clock, seen, storage };
}

describe("GCS flavor of the S3 adapter", () => {
  it("carries the lifecycle class in the custom time: room = now, drop = early enough to reach the room threshold after the drop life", () => {
    const iso = (u: number) => new Date(u * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    expect(customTimeFor("room", T0)).toBe(iso(T0));
    const drop = Date.parse(customTimeFor("drop", T0)) / 1000;
    // a rule "delete when daysSinceCustomTime >= room life" then fires LIFE_DAYS.drop days after the upload
    expect(drop + LIFE_DAYS.room * 86_400).toBe(T0 + LIFE_DAYS.drop * 86_400);
  });

  it("presigns a write-once PUT with a generation precondition and a custom time, and no tag and no If-None-Match", async () => {
    const { storage } = rig();
    const put = await storage.presignPut(keyFor(randomId()), {
      size: 10,
      ttlSeconds: 600,
      blobClass: "drop",
    });
    expect(put.headers["x-goog-if-generation-match"]).toBe("0");
    expect(put.headers["x-goog-custom-time"]).toBe(customTimeFor("drop", T0));
    expect(put.headers["x-amz-tagging"]).toBeUndefined();
    expect(put.headers["if-none-match"]).toBeUndefined();
    const signedHeaders = new URL(put.url).searchParams.get("X-Amz-SignedHeaders") ?? "";
    expect(signedHeaders).toContain("x-goog-if-generation-match");
    expect(signedHeaders).toContain("x-goog-custom-time");
    expect(new URL(put.url).host).toBe("storage.googleapis.com");
  });

  it("starts a multipart upload with the custom time and no tag", async () => {
    const { storage, seen } = rig(
      () =>
        new Response(
          "<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>",
        ),
    );
    const r = await storage.createMultipart(keyFor(randomId()), { size: 5000, blobClass: "room" });
    expect(r.providerUploadId).toBe("u1");
    expect(seen[0]?.headers.get("x-goog-custom-time")).toBe(customTimeFor("room", T0));
    expect(seen[0]?.headers.get("x-amz-tagging")).toBeNull();
    // GCS refuses a request that mixes the two header families: the signature goes in the query, so no x-amz header is sent
    const names = [...(seen[0] as Seen).headers.keys()];
    expect(names.filter((n) => n.startsWith("x-amz-"))).toEqual([]);
    expect(seen[0]?.headers.get("authorization")).toBeNull();
    const url = new URL((seen[0] as Seen).url);
    expect(url.searchParams.has("uploads")).toBe(true);
    expect(url.searchParams.get("X-Amz-SignedHeaders")).toContain("x-goog-custom-time");
    expect(url.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
  });

  it("keeps the provider's error code and message for the operator, never the key or a URL", async () => {
    const { storage } = rig(
      () =>
        new Response(
          "<Error><Code>InvalidArgument</Code><Message>Bad header for GOOGHMAC see https://x.test/o?X-Amz-Signature=abc</Message><StringToSign>SECRETSTRING</StringToSign></Error>",
          { status: 400 },
        ),
    );
    const e = (await storage
      .createMultipart(keyFor(randomId()), { size: 5000, blobClass: "drop" })
      .catch((x: unknown) => x)) as { message: string; detail: string };
    expect(e.message).toBe("storage error 400");
    expect(e.detail).toContain("start of a multipart upload: 400 InvalidArgument: Bad header");
    for (const never of ["GOOGHMAC", "X-Amz-Signature", "SECRETSTRING", "https://"])
      expect(e.detail).not.toContain(never);
  });

  it("promotes drop to room by moving the custom time forward through the JSON API with a bearer token", async () => {
    const { storage, seen, clock } = rig();
    clock.advance(3600);
    const key = keyFor(randomId());
    await storage.retag(key, "room");
    const s = seen[0] as Seen;
    expect(s.method).toBe("PATCH");
    expect(s.url).toBe(
      `https://storage.googleapis.com/storage/v1/b/liro-test/o/${encodeURIComponent(key)}`,
    );
    expect(s.headers.get("authorization")).toBe("Bearer tok-123");
    expect(JSON.parse(s.body)).toEqual({ customTime: customTimeFor("room", T0 + 3600) });
  });

  it("a refused promotion is a storage error, never silent, and a bad key never reaches the network", async () => {
    const { storage, seen } = rig(() => new Response("{}", { status: 403 }));
    await expect(storage.retag(keyFor(randomId()), "room")).rejects.toMatchObject({
      code: "UNAVAILABLE",
    });
    await expect(storage.retag("../x", "room")).rejects.toBeTruthy();
    expect(seen).toHaveLength(1);
  });

  it("the aws flavor is unchanged: tags and If-None-Match", async () => {
    const clock = new ManualClock(T0);
    const storage = new S3Storage({
      endpoint: "https://s3.test",
      region: "r",
      bucket: "b",
      accessKeyId: "a",
      secretAccessKey: "s",
      pathStyle: true,
      clock,
    });
    const put = await storage.presignPut(keyFor(randomId()), {
      size: 1,
      ttlSeconds: 60,
      blobClass: "room",
    });
    expect(put.headers["x-amz-tagging"]).toBe("liro-class=room");
    expect(put.headers["if-none-match"]).toBe("*");
  });
});
