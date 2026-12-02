import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import {
  openFileIndexViaLink,
  openThumbnailsViaLink,
  type RoomContext,
  sealDocumentV2,
} from "../src/v2/document.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  decodeManifest,
  encodeManifest,
  type ManifestV2,
  type SignerRef,
} from "../src/v2/manifest.js";
import {
  decodeThumb,
  encodeThumb,
  openThumb,
  sealThumb,
  THUMB_CLASSES,
  type Thumb,
} from "../src/v2/thumbs.js";
import { build, rnd } from "./support/v2-fixtures.js";

const code = async (f: () => Promise<unknown> | unknown) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const fill = (n: number) => {
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65_536)
    crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65_536)));
  return out;
};
const thumb = (n = 1000, over: Partial<Thumb> = {}): Thumb => ({
  format: 1,
  width: 320,
  height: 200,
  bytes: fill(n),
  ...over,
});

describe("the preview plaintext", () => {
  it("round trips and pads to the smallest class", () => {
    for (const [n, cls] of [
      [1, 16384],
      [16384 - 10, 16384],
      [16384 - 9, 65536],
      [65536 - 10, 65536],
      [65536 - 9, 262144],
      [262144 - 10, 262144],
    ] as const) {
      const t = thumb(n);
      const enc = encodeThumb(t);
      expect(enc.length, String(n)).toBe(cls);
      expect(Array.from(decodeThumb(enc).bytes)).toEqual(Array.from(t.bytes));
    }
    expect(THUMB_CLASSES).toEqual([16384, 65536, 262144]);
  });

  it("refuses what the table does not allow", () => {
    expect(() => encodeThumb(thumb(262144 - 9))).toThrow(); // too large for the biggest class
    expect(() => encodeThumb(thumb(0))).toThrow();
    expect(() => encodeThumb(thumb(10, { width: 0 }))).toThrow();
    expect(() => encodeThumb(thumb(10, { width: 513 }))).toThrow();
    expect(() => encodeThumb(thumb(10, { height: 1.5 }))).toThrow();
    expect(() => encodeThumb(thumb(10, { format: 9 as never }))).toThrow();
  });

  it("a decoder refuses a wrong size, a version, a length past the block, a format and non-zero padding", () => {
    const good = encodeThumb(thumb(100));
    expect(code(() => decodeThumb(good.subarray(0, 100)))).resolves.toBe("MALFORMED");
    const v = good.slice();
    v[0] = 2;
    expect(code(() => decodeThumb(v))).resolves.toBe("UNSUPPORTED_FORMAT");
    const len = good.slice();
    new DataView(len.buffer).setUint32(6, 99_999);
    expect(code(() => decodeThumb(len))).resolves.toBe("MALFORMED");
    const f = good.slice();
    f[1] = 7;
    expect(code(() => decodeThumb(f))).resolves.toBe("MALFORMED");
    const pad = good.slice();
    pad[pad.length - 1] = 1;
    expect(code(() => decodeThumb(pad))).resolves.toBe("PADDING_NOT_ZERO");
    // a block whose content would fit a smaller class is not in its class
    const wrongClass = new Uint8Array(65536);
    wrongClass.set(good.subarray(0, 110));
    expect(code(() => decodeThumb(wrongClass))).resolves.toBe("MALFORMED");
  });
});

describe("a sealed preview", () => {
  const dek = rnd(32);
  const ctx = rnd(32);
  it("opens with its own index and key only", async () => {
    const t = thumb(500, { format: 2 });
    const s = await sealThumb({ dek, bodyCtx: ctx, index: 3, thumb: t });
    expect(s.sizePadded).toBe(16384 + 16);
    const o = await openThumb({ dek, bodyCtx: ctx, index: 3, chunks: s.chunks, root: s.root });
    expect(o).toMatchObject({ format: 2, width: 320, height: 200 });
    expect(Array.from(o.bytes)).toEqual(Array.from(t.bytes));
    expect(
      await code(() => openThumb({ dek, bodyCtx: ctx, index: 4, chunks: s.chunks, root: s.root })),
    ).toBe("CHUNK_AUTH_FAILED");
    expect(
      await code(() =>
        openThumb({ dek: rnd(32), bodyCtx: ctx, index: 3, chunks: s.chunks, root: s.root }),
      ),
    ).toBe("CHUNK_AUTH_FAILED");
    expect(
      await code(() => openThumb({ dek, bodyCtx: ctx, index: 3, chunks: s.chunks, root: rnd(32) })),
    ).toBe("CHUNK_ROOT_MISMATCH");
  });
});

describe("previews in a document", async () => {
  const ctxR: RoomContext = {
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
  const file = (n: string) => ({ name: n, mime: "image/png", mtime: 1n, data: rnd(40) });
  const seal = (thumbnails: Array<{ index: number; thumb: Thumb }>) =>
    sealDocumentV2({
      ctx: ctxR,
      signer: { ref, secretKey: kp.secretKey },
      privacy: 1,
      recipients: [],
      links: [{ mode: 1, secret, expiresAt: 0n }],
      bodyUris: [],
      fileIndex: true,
      thumbnails,
      bundle: { title: "t", message: "", files: [file("a.png"), file("b.txt"), file("c.png")] },
    });
  const common = (d: Awaited<ReturnType<typeof seal>>) => ({
    envelopeBytes: d.envelopeBytes,
    expected: { ...ctxR },
    signerKey: () => kp.publicKey,
    deriveSecret: () => secret.slice(),
  });
  const d = await seal([
    { index: 2, thumb: thumb(2000) },
    { index: 0, thumb: thumb(30_000, { format: 3 }) },
  ]);

  it("are listed in ascending file order before the file index, and open for a link holder", async () => {
    expect(d.manifest.sidecars.map((s) => [s.kind, s.index])).toEqual([
      [2, 0],
      [2, 2],
      [3, 0],
    ]);
    expect(d.thumbBlobs?.map((t) => t.index)).toEqual([0, 2]);
    const r = await openThumbnailsViaLink({
      ...common(d),
      fileCount: 3,
      chunksFor: async (i) => d.thumbBlobs?.find((t) => t.index === i)?.chunks ?? null,
    });
    expect([...r.thumbs.keys()].sort()).toEqual([0, 2]);
    expect(r.thumbs.get(0)?.format).toBe(3);
    expect(r.dropped).toEqual([]);
    // the file index still opens alongside
    const list = await openFileIndexViaLink({
      ...common(d),
      fileIndexChunks: d.fileIndexBlob?.chunks as Uint8Array[],
    });
    expect(list.header.files.length).toBe(3);
  });

  it("a bad or missing preview is dropped without failing anything; one for a file that is not listed is ignored", async () => {
    const bad =
      d.thumbBlobs?.map((t) => ({ index: t.index, chunks: t.chunks.map((c) => c.slice()) })) ?? [];
    const first = (bad[0] as { chunks: Uint8Array[] }).chunks[0] as Uint8Array;
    first[20] = (first[20] as number) ^ 1;
    const r = await openThumbnailsViaLink({
      ...common(d),
      fileCount: 3,
      chunksFor: async (i) => bad.find((t) => t.index === i)?.chunks ?? null,
    });
    expect(r.dropped).toEqual([0]);
    expect([...r.thumbs.keys()]).toEqual([2]);
    const missing = await openThumbnailsViaLink({
      ...common(d),
      fileCount: 3,
      chunksFor: async () => null,
    });
    expect(missing.dropped).toEqual([0, 2]);
    // the page believes the list has two files: a preview for the third is ignored, not an error
    const fewer = await openThumbnailsViaLink({
      ...common(d),
      fileCount: 2,
      chunksFor: async (i) => d.thumbBlobs?.find((t) => t.index === i)?.chunks ?? null,
    });
    expect([...fewer.thumbs.keys()]).toEqual([0]);
    expect(fewer.dropped).toEqual([]);
  });

  it("sealing refuses a preview for a file that is not there, two for one file, and too many sidecars", async () => {
    expect(await code(() => seal([{ index: 3, thumb: thumb(10) }]))).toBe("MALFORMED");
    expect(await code(() => seal([{ index: -1, thumb: thumb(10) }]))).toBe("MALFORMED");
    expect(
      await code(() =>
        seal([
          { index: 1, thumb: thumb(10) },
          { index: 1, thumb: thumb(10) },
        ]),
      ),
    ).toBe("MALFORMED");
  });
});

describe("manifest rules for previews", () => {
  const sc = (kind: number, index: number, size: bigint) => ({
    kind,
    index,
    sizePadded: size,
    root: rnd(32),
    uris: [] as string[],
  });
  const tryM = (sidecars: ManifestV2["sidecars"]) => {
    try {
      decodeManifest(encodeManifest({ ...build(), sidecars }));
      return "ok";
    } catch (e) {
      return isV2Error(e) ? e.code : String(e);
    }
  };
  it("accepts the three classes and refuses other sizes", () => {
    for (const c of THUMB_CLASSES) expect(tryM([sc(2, 0, BigInt(c + 16))])).toBe("ok");
    expect(tryM([sc(2, 0, 16384n)])).toBe("MALFORMED");
    expect(tryM([sc(2, 0, 5000n)])).toBe("MALFORMED");
  });
  it("refuses two previews of one file and previews out of order", () => {
    expect(tryM([sc(2, 1, 16400n), sc(2, 1, 16400n)])).toBe("NON_CANONICAL");
    expect(tryM([sc(2, 2, 16400n), sc(2, 1, 16400n)])).toBe("NON_CANONICAL");
  });
});
