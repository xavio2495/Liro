import { describe, expect, it } from "vitest";
import { GatewayError } from "../src/client.js";
import { startUpload } from "../src/flows.js";
import { mockGateway } from "../src/mock.js";
import { uploadBlob } from "../src/uploader.js";

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const noSleep = async () => {};

async function init(gw: ReturnType<typeof mockGateway>, size: number) {
  const r = await startUpload(gw, { blobs: [{ role: "body", size, deleteVerifier: "x" }] });
  return { r, blob: r.blobs[0]! };
}

describe("uploadBlob", () => {
  it("uploads a multipart blob and completes with the right bytes", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const data = rnd(3500);
    const { r, blob } = await init(gw, 3500);
    const progress: number[] = [];
    const up = await uploadBlob(gw, r.uploadId, r.uploadCap, blob, data, {
      onProgress: (n) => progress.push(n),
    });
    expect(up.parts.map((p) => p.partNumber)).toEqual([1, 2, 3, 4]);
    expect(progress.at(-1)).toBe(3500);
    expect(progress).toEqual([...progress].sort((a, b) => a - b)); // never goes backwards
    await gw.completeUpload(r.uploadId, r.uploadCap, {
      blobs: [{ blobId: blob.blobId, parts: up.parts }],
    });
  });

  it("uploads a single-request blob with no parts to report", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const { r, blob } = await init(gw, 200);
    const up = await uploadBlob(gw, r.uploadId, r.uploadCap, blob, rnd(200));
    expect(up.parts).toEqual([]);
  });

  it("resumes: parts the storage already holds are not sent again", async () => {
    const sent: string[] = [];
    const gw = mockGateway({
      config: { partSize: 1000 },
      hook: (op) => void (op === "putPart" && sent.push(op)),
    });
    const data = rnd(4000);
    const { r, blob } = await init(gw, 4000);
    // a first run that dies after two parts
    await gw.putPart(blob.partUrls[0]!, data.slice(0, 1000));
    await gw.putPart(blob.partUrls[1]!, data.slice(1000, 2000));
    sent.length = 0;
    const up = await uploadBlob(gw, r.uploadId, r.uploadCap, blob, data);
    expect(sent).toHaveLength(2); // only parts 3 and 4
    expect(up.parts).toHaveLength(4);
    await gw.completeUpload(r.uploadId, r.uploadCap, {
      blobs: [{ blobId: blob.blobId, parts: up.parts }],
    });
  });

  it("retries a transient failure with backoff and then succeeds", async () => {
    let failures = 2;
    const waits: number[] = [];
    const gw = mockGateway({
      config: { partSize: 1000 },
      hook: (op) => {
        if (op === "putPart" && failures-- > 0) throw new GatewayError("UNAVAILABLE", "busy", 503);
      },
    });
    const { r, blob } = await init(gw, 500);
    await uploadBlob(gw, r.uploadId, r.uploadCap, blob, rnd(500), {
      sleep: async (ms) => void waits.push(ms),
    });
    expect(waits).toEqual([400, 800]);
  });

  it("gives up after the attempts and surfaces the error", async () => {
    const gw = mockGateway({
      config: { partSize: 1000 },
      hook: (op) => {
        if (op === "putPart") throw new GatewayError("UNAVAILABLE", "busy", 503);
      },
    });
    const { r, blob } = await init(gw, 500);
    await expect(
      uploadBlob(gw, r.uploadId, r.uploadCap, blob, rnd(500), { sleep: noSleep, attempts: 3 }),
    ).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });

  it("does not retry a refusal: a 4xx other than an expired link stops at once", async () => {
    let calls = 0;
    const gw = mockGateway({
      config: { partSize: 1000 },
      hook: (op) => {
        if (op === "putPart") {
          calls++;
          throw new GatewayError("STORAGE_BAD_SIZE", "wrong size", 400);
        }
      },
    });
    const { r, blob } = await init(gw, 500);
    await expect(
      uploadBlob(gw, r.uploadId, r.uploadCap, blob, rnd(500), { sleep: noSleep }),
    ).rejects.toMatchObject({ code: "STORAGE_BAD_SIZE" });
    expect(calls).toBe(1);
  });

  it("re-signs a link that ran out and continues", async () => {
    const t = { v: 1_800_000_000 };
    const realNow = Date.now;
    // the mock's clock is seconds; make Date.now agree with it so the client's own expiry check sees the same time
    Date.now = () => t.v * 1000;
    try {
      const gw = mockGateway({ config: { partSize: 1000 }, now: () => t.v });
      const { r, blob } = await init(gw, 300); // single mode: link lives 10 minutes
      t.v += 700; // the link is now stale
      const up = await uploadBlob(gw, r.uploadId, r.uploadCap, blob, rnd(300));
      expect(up.parts).toEqual([]);
      expect((await gw.uploadStatus(r.uploadId, r.uploadCap)).blobs[0]!.uploaded).toBe(true);
    } finally {
      Date.now = realNow;
    }
  });

  it('treats "already uploaded" as done', async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const { r, blob } = await init(gw, 100);
    const data = rnd(100);
    await gw.putPart(blob.partUrls[0]!, data);
    const up = await uploadBlob(gw, r.uploadId, r.uploadCap, blob, data); // the status call already shows it
    expect(up.parts).toEqual([]);
  });

  it("stops when cancelled", async () => {
    const gw = mockGateway({ config: { partSize: 100 } });
    const ctl = new AbortController();
    const { r, blob } = await init(gw, 1000);
    let puts = 0;
    const hooked = {
      ...gw,
      putPart: async (...a: Parameters<typeof gw.putPart>) => {
        if (++puts === 2) ctl.abort(new Error("cancelled"));
        return gw.putPart(...a);
      },
    };
    await expect(
      uploadBlob(hooked as typeof gw, r.uploadId, r.uploadCap, blob, rnd(1000), {
        signal: ctl.signal,
        concurrency: 1,
      }),
    ).rejects.toThrow("cancelled");
    expect(puts).toBeLessThan(10);
  });

  it("refuses data that does not match the announced size", async () => {
    const gw = mockGateway({ config: { partSize: 1000 } });
    const { r, blob } = await init(gw, 2500);
    await expect(uploadBlob(gw, r.uploadId, r.uploadCap, blob, rnd(1500))).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
  });

  it("keeps at most `concurrency` parts in flight", async () => {
    let inFlight = 0;
    let peak = 0;
    const gw = mockGateway({
      config: { partSize: 100 },
      hook: async (op) => {
        if (op === "putPart") {
          inFlight++;
          peak = Math.max(peak, inFlight);
          await new Promise((x) => setTimeout(x, 3));
          inFlight--;
        }
      },
    });
    const { r, blob } = await init(gw, 1000);
    await uploadBlob(gw, r.uploadId, r.uploadCap, blob, rnd(1000), { concurrency: 3 });
    expect(peak).toBeGreaterThan(1);
    expect(peak).toBeLessThanOrEqual(3);
  });
});
