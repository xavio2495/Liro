// Two `complete` calls of one upload at the same time (a double click, a retry that lands on a second instance). A real
// store forgets a multipart upload once it is completed, so the slower call's storage calls fail although the work is done.
import { afterEach, describe, expect, it, vi } from "vitest";
import { FsStorage } from "../src/storage/fs.js";
import { type GatewayStore, SqliteStore } from "../src/store.js";
import { bytes, type Harness, makeHarness, PART, sha256, token } from "./support/harness.js";
import { lazyPgStore } from "./support/pg.js";

const live: Harness[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const h of live.splice(0)) h.cleanup();
});
const mk = (env: Record<string, string> = {}) => {
  const h = makeHarness({ env });
  live.push(h);
  return h;
};

async function openUpload(h: Harness, withHash = true) {
  const data = bytes(PART * 3 + 17);
  const del = token();
  const init = await h.call("POST", "/v1/uploads", {
    body: {
      blobs: [
        {
          role: "body",
          size: data.length,
          ...(withHash ? { sha256: sha256(data) } : {}),
          fetchVerifiers: [{ kind: "link", id: "k", h: token().h }],
          deleteVerifier: del.h,
        },
      ],
    },
  });
  const b = init.json.blobs[0];
  for (let n = 1; n <= b.partCount; n++) {
    const start = (n - 1) * b.partSize;
    const r = await h.send(
      b.partUrls[n - 1],
      data.slice(start, Math.min(start + b.partSize, data.length)),
    );
    expect(r.status).toBe(200);
  }
  const complete = () =>
    h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
      bearer: init.json.uploadCap,
      body: { blobs: [{ blobId: b.blobId }] },
    });
  return { complete, blobId: b.blobId as string };
}

const gone = () => new Error("NoSuchUpload: the specified multipart upload does not exist");

describe("a concurrent complete", () => {
  it("succeeds for both when the second storage completion fails because the first already did it", async () => {
    const h = mk();
    const u = await openUpload(h);
    const real = FsStorage.prototype.completeMultipart;
    let calls = 0;
    let secondArrived!: () => void;
    let firstDone!: () => void;
    const arrived = new Promise<void>((r) => {
      secondArrived = r;
    });
    const done = new Promise<void>((r) => {
      firstDone = r;
    });
    vi.spyOn(FsStorage.prototype, "completeMultipart").mockImplementation(async function (
      this: FsStorage,
      ...args
    ) {
      if (++calls === 1) {
        await arrived; // both calls are past the read-only pass before either completes
        const r = await real.apply(this, args);
        firstDone();
        return r;
      }
      secondArrived();
      await done;
      throw gone();
    });
    const [x, y] = await Promise.all([u.complete(), u.complete()]);
    expect(calls).toBe(2);
    expect([x.status, y.status]).toEqual([200, 200]);
    expect(x.json.blobs[0].state).toBe("ready");
    expect(y.json.blobs[0].state).toBe("ready");
  });

  it("succeeds when the other instance finishes between the first look and the part listing", async () => {
    const h = mk();
    const u = await openUpload(h);
    const realList = FsStorage.prototype.listParts;
    const realComplete = FsStorage.prototype.completeMultipart;
    vi.spyOn(FsStorage.prototype, "listParts").mockImplementationOnce(async function (
      this: FsStorage,
      key,
      id,
    ) {
      const have = await realList.call(this, key, id);
      await realComplete.call(this, key, id, have); // "the other instance"
      throw gone();
    });
    const r = await u.complete();
    expect(r.status).toBe(200);
    expect(r.json.blobs[0].state).toBe("ready");
  });

  it("does not swallow a completion that really failed: no object, so the error stands and the upload stays open", async () => {
    const h = mk();
    const u = await openUpload(h);
    const spy = vi
      .spyOn(FsStorage.prototype, "completeMultipart")
      .mockRejectedValueOnce(new Error("storage is down"));
    const first = await u.complete();
    expect(first.status).toBeGreaterThanOrEqual(500);
    spy.mockRestore();
    expect((await u.complete()).status).toBe(200);
  });

  it("does not accept an object of another size as the finished one", async () => {
    const h = mk();
    const u = await openUpload(h);
    vi.spyOn(FsStorage.prototype, "completeMultipart").mockImplementationOnce(async () => {
      vi.spyOn(FsStorage.prototype, "head").mockResolvedValue({ size: 5 });
      throw new Error("storage is down");
    });
    const r = await u.complete();
    expect(r.status).toBeGreaterThanOrEqual(500);
  });
});

const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** A store whose read of an upload's blobs is slow, as on a database with real latency. */
function slowReads(): GatewayStore {
  const base: GatewayStore =
    process.env.LIRO_TEST_STORE === "pg" ? lazyPgStore() : new SqliteStore(":memory:");
  return new Proxy(base, {
    get(t, name) {
      const v = Reflect.get(t, name) as unknown;
      if (typeof v !== "function") return v;
      const call = (...args: unknown[]) => (v as (...a: unknown[]) => unknown).apply(t, args);
      if (name !== "getBlobsByUpload") return call;
      return async (...args: unknown[]) => {
        await pause(100);
        return call(...args);
      };
    },
  });
}

describe("the 202 answer of a large upload", () => {
  it("says verifying, even when the background verifier has already finished", async () => {
    const h = makeHarness({
      env: { VERIFY_SYNC_MAX_BYTES: "1024" },
      overrides: { store: slowReads() },
    });
    live.push(h);
    const u = await openUpload(h);
    const r = await u.complete();
    expect(r.status).toBe(202);
    expect(r.json.blobs[0].state).toBe("verifying");
    // let the verifier finish before the store is closed
    for (let i = 0; i < 100 && (await h.gw.store.blobsInState("verifying", 1)).length > 0; i++)
      await pause(20);
    await pause(50);
    expect((await h.gw.store.getBlob(u.blobId))?.state).toBe("ready");
  });
});
