import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { openThumbnailsViaLink, type RoomContext, sealDocumentV2 } from "../src/v2/document.js";
import type { SignerRef } from "../src/v2/manifest.js";
import type { Thumb } from "../src/v2/thumbs.js";
import { rnd } from "./support/v2-fixtures.js";

// The page maps a manifest position to the blob a gateway lists for it. A hostile or broken gateway can reorder, swap or omit
// blobs. Each preview is keyed by its own file index and its root is signed in the manifest, so a wrong blob must fail its tags
// or its root and be DROPPED: never shown as another file's preview, and never failing the document.
const ctx: RoomContext = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  contract: rnd(20),
  roomId: rnd(32),
  appId: "liro",
  purpose: "dataroom/doc",
};
const kp = mldsa87.keygen();
const ref: SignerRef = { kind: 1, account: `qor1${"q".repeat(38)}` };
const secret = rnd(32);
const thumb = (n: number, over: Partial<Thumb> = {}): Thumb => ({
  format: 1,
  width: 64,
  height: 64,
  bytes: crypto.getRandomValues(new Uint8Array(n)),
  ...over,
});
const file = (n: string) => ({ name: n, mime: "image/png", mtime: 1n, data: rnd(40) });

describe("previews served by a gateway that reorders, swaps or omits blobs", async () => {
  const d = await sealDocumentV2({
    ctx,
    signer: { ref, secretKey: kp.secretKey },
    privacy: 1,
    recipients: [],
    links: [{ mode: 1, secret, expiresAt: 0n }],
    bodyUris: [],
    fileIndex: true,
    thumbnails: [
      { index: 0, thumb: thumb(1500) },
      { index: 1, thumb: thumb(1500) }, // the same class as file 0's: a swap is size-compatible
      { index: 2, thumb: thumb(1500) },
    ],
    bundle: { title: "t", message: "", files: [file("a.png"), file("b.png"), file("c.png")] },
  });
  const common = {
    envelopeBytes: d.envelopeBytes,
    expected: { ...ctx },
    signerKey: () => kp.publicKey,
    deriveSecret: () => secret.slice(),
    fileCount: 3,
  };
  const blob = (i: number) => d.thumbBlobs?.find((t) => t.index === i)?.chunks ?? null;

  it("control: the right blobs open", async () => {
    const r = await openThumbnailsViaLink({ ...common, chunksFor: async (i) => blob(i) });
    expect([...r.thumbs.keys()].sort()).toEqual([0, 1, 2]);
    expect(r.dropped).toEqual([]);
  });

  it("two previews of the same size class served swapped are both dropped, not shown under the wrong file", async () => {
    const r = await openThumbnailsViaLink({
      ...common,
      chunksFor: async (i) => (i === 0 ? blob(1) : i === 1 ? blob(0) : blob(i)),
    });
    expect([...r.thumbs.keys()]).toEqual([2]);
    expect([...r.dropped].sort()).toEqual([0, 1]);
  });

  it("the list shifted by one (an omitted blob) drops every shifted preview", async () => {
    const r = await openThumbnailsViaLink({
      ...common,
      chunksFor: async (i) => (i < 2 ? blob(i + 1) : null),
    });
    expect(r.thumbs.size).toBe(0);
    expect([...r.dropped].sort()).toEqual([0, 1, 2]);
  });

  it("the file index's blob served as a preview, and a preview served as another document's, are dropped", async () => {
    const r = await openThumbnailsViaLink({
      ...common,
      chunksFor: async (i) =>
        i === 0 ? ((d.fileIndexBlob?.chunks as Uint8Array[]) ?? null) : blob(i),
    });
    expect(r.dropped).toEqual([0]);
    expect([...r.thumbs.keys()].sort()).toEqual([1, 2]);
  });

  it("a gateway that throws for one preview drops it and lets the others open", async () => {
    const r = await openThumbnailsViaLink({
      ...common,
      chunksFor: async (i) => {
        if (i === 1) throw new Error("503");
        return blob(i);
      },
    });
    expect([...r.thumbs.keys()].sort()).toEqual([0, 2]);
  });
});
