// dev-tester: the links the gateway signs for a Google Cloud Storage bucket must be accepted by the web app's gateway client.
import { httpGateway } from "@liro/gateway-client";
import { describe, expect, it } from "vitest";
import { S3Storage } from "../../gateway/src/storage/s3.js";
import { keyFor } from "../../gateway/src/storage/types.js";

const storage = new S3Storage({
  endpoint: "https://storage.googleapis.com",
  region: "auto",
  bucket: "liro-test",
  accessKeyId: "GOOGTESTKEY",
  secretAccessKey: "s".repeat(40),
  pathStyle: true,
  flavor: "gcs",
  clock: { now: () => 1_800_000_000 },
});
const put = async (req: unknown) => {
  const sent: Record<string, string>[] = [];
  const client = httpGateway(
    "https://gw.example",
    async () => new Response("{}"),
    async (_u, init) => {
      sent.push(init?.headers as Record<string, string>);
      return new Response(null, { status: 200, headers: { etag: '"x"' } });
    },
  );
  await client.putPart(req as never, new Uint8Array(100));
  return sent[0] ?? {};
};

describe("the web client and the Google bucket", () => {
  it("a multipart part link is accepted", async () => {
    const req = await storage.presignPart(keyFor("a".repeat(26)), "upload-1", 1, {
      size: 100,
      ttlSeconds: 60,
    });
    await expect(put(req)).resolves.toBeDefined();
  });
  // GCS-UP-1: the single-request upload link signs x-goog-if-generation-match and x-goog-custom-time, and the client's header
  // allow-list knows only the x-amz- spellings, so it refuses the link before anything is sent.
  it("GCS-UP-1: a single-request upload link is accepted and its signed headers are sent", async () => {
    const req = await storage.presignPut(keyFor("a".repeat(26)), {
      size: 100,
      ttlSeconds: 60,
      blobClass: "drop",
    });
    const headers = await put(req);
    expect(headers["x-goog-if-generation-match"]).toBe("0");
    expect(headers["x-goog-custom-time"]).toBe(req.headers?.["x-goog-custom-time"]);
  });
  it("no other Google header is let through", async () => {
    const signed = await storage.presignPut(keyFor("a".repeat(26)), {
      size: 100,
      ttlSeconds: 60,
      blobClass: "drop",
    });
    for (const name of [
      "x-goog-acl",
      "x-goog-meta-note",
      "x-goog-copy-source",
      "x-goog-custom-time-2",
      "x-goog-if-generation-match ",
      "x-goog-user-project",
    ]) {
      const req = { ...signed, headers: { ...signed.headers, [name]: "public-read" } };
      await expect(put(req), name).rejects.toThrow(/not allowed/);
    }
  });
});
