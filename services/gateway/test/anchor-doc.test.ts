import { describe, expect, it } from "vitest";
import { type DocRow, SqliteStore } from "../src/store.js";

const row = (upload: string, over: Partial<DocRow> = {}): DocRow => ({
  docId: "d".repeat(64),
  epoch: 0,
  manifestHash: "b".repeat(64),
  uploadId: upload,
  roomId: "a".repeat(64),
  envelopeBlob: `e-${upload}`,
  rosterBlob: null,
  bodyBlob: `b-${upload}`,
  sidecars: [],
  sizePadded: 1,
  state: "unanchored",
  createdAt: 100,
  expiresAt: 10_000,
  checkedAt: 100,
  ...over,
});

describe("anchorDoc", () => {
  it("anchors one candidate and removes the other unanchored ones of the epoch, not other epochs", async () => {
    const s = new SqliteStore(":memory:");
    for (const r of [row("u1"), row("u2"), row("u3"), row("u4", { epoch: 1 })])
      await s.insertDoc(r, 8);
    expect(await s.anchorDoc(row("u1"))).toBe("anchored");
    const rows = await s.getDocRows("d".repeat(64));
    expect(rows.map((r) => [r.uploadId, r.state])).toEqual([
      ["u1", "anchored"],
      ["u4", "unanchored"],
    ]);
  });

  it("a candidate that is gone changes nothing, and never takes the anchored row with it", async () => {
    const s = new SqliteStore(":memory:");
    for (const r of [row("u1"), row("u2"), row("u3")]) await s.insertDoc(r, 8);
    await s.anchorDoc(row("u1"));
    expect(await s.anchorDoc(row("u3"))).toBe("gone");
    expect(await s.anchorDoc(row("u1"))).toBe("anchored"); // repeating the settled one is harmless
    const rows = await s.getDocRows("d".repeat(64));
    expect(rows.map((r) => [r.uploadId, r.state])).toEqual([["u1", "anchored"]]);
  });

  it("a late candidate for an epoch that is already anchored is dropped, not promoted", async () => {
    const s = new SqliteStore(":memory:");
    await s.insertDoc(row("u1"), 8);
    await s.anchorDoc(row("u1"));
    await s.insertDoc(row("u2", { createdAt: 200 }), 8);
    expect(await s.anchorDoc(row("u2", { createdAt: 200 }))).toBe("superseded");
    const rows = await s.getDocRows("d".repeat(64));
    expect(rows.map((r) => r.uploadId)).toEqual(["u1"]);
  });

  it("pending rows come back in a stable order when registered in the same second", async () => {
    const s = new SqliteStore(":memory:");
    for (const u of ["u3", "u1", "u2"]) await s.insertDoc(row(u), 8);
    expect((await s.liveUnanchoredDocs(0, 10)).map((r) => r.uploadId)).toEqual(["u1", "u2", "u3"]);
  });
});
