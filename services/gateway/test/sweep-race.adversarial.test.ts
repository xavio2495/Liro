import { afterEach, describe, expect, it } from "vitest";
import { bytes, type Harness, makeHarness, uploadOne } from "./support/harness.js";

// Regression (fixed in d4d0ff6): sweep() read a batch of due blobs, then deletes each object and writes
// state 'expired' unconditionally. A PATCH that extends the lifetime of a blob that is still in the batch, while the
// sweeper is busy with an earlier one, is overwritten: the object is deleted although its new expiry is in the future.
const DAY = 86_400;
const live: Harness[] = [];
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});

describe("sweeper versus a lifetime extension", () => {
  it("does not delete an object whose lifetime was extended after the sweeper listed it", async () => {
    const h = makeHarness();
    live.push(h);
    const a = await uploadOne(h, bytes(300, 1), { ttlDays: 1 });
    const b = await uploadOne(h, bytes(300, 2), { ttlDays: 1 });
    h.clock.set(h.clock.now() + 2 * DAY); // both are due

    const realDelete = h.gw.storage.delete.bind(h.gw.storage);
    let patched = false;
    let patchStatus = 0;
    h.gw.storage.delete = async (key: string) => {
      if (!patched) {
        patched = true; // the owner of b extends it while the sweeper is deleting the first object
        const r = await h.call("PATCH", `/v1/blobs/${b.blobId}`, {
          bearer: b.del.token,
          body: { ttlDays: 7 },
        });
        patchStatus = r.status;
      }
      return realDelete(key);
    };
    await h.gw.service.sweep();

    const rowB = await h.gw.store.getBlob(b.blobId);
    expect(patchStatus, "the extension itself must be accepted").toBe(204);
    expect(rowB?.state, "the extended blob must stay ready").toBe("ready");
    expect(rowB?.expiresAt).toBeGreaterThan(h.clock.now());
    expect(
      await h.gw.storage.head(rowB?.storageKey as string),
      "its object must still exist",
    ).not.toBeNull();
    expect(a.blobId).not.toBe(b.blobId);
  });
});
