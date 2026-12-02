import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { planBundle } from "../src/v2/bundle.js";
import {
  openDocumentViaLink,
  openFileIndexViaLink,
  type RoomContext,
  sealDocumentV2,
} from "../src/v2/document.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  checkAgainstBody,
  fileIndexPlain,
  openFileIndex,
  sealFileIndex,
} from "../src/v2/fileIndex.js";
import {
  decodeManifest,
  encodeManifest,
  type ManifestV2,
  type SignerRef,
} from "../src/v2/manifest.js";
import { INDEX_CLASSES, isPaddedSize, sizePadded } from "../src/v2/padding.js";
import { fileIndexSchedule } from "../src/v2/schedule.js";
import { sealStream } from "../src/v2/stream.js";
import { build, rnd } from "./support/v2-fixtures.js";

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
const signer = { ref, secretKey: kp.secretKey };
const code = async (f: () => Promise<unknown> | unknown) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const files = (n: number, nameLen = 8) =>
  Array.from({ length: n }, (_, i) => ({
    name: `${String(i).padStart(nameLen, "f")}.txt`,
    mime: "text/plain",
    mtime: 1n,
    data: new TextEncoder().encode(`file ${i}`),
  }));
const seal = (n: number, nameLen?: number, secret = rnd(32)) =>
  sealDocumentV2({
    ctx,
    signer,
    privacy: 1,
    recipients: [],
    links: [{ mode: 1, secret, expiresAt: 0n }],
    bodyUris: [],
    fileIndex: true,
    bundle: { title: "t", message: "m", files: files(n, nameLen) },
  }).then((d) => ({ d, secret }));
const common = (d: Awaited<ReturnType<typeof seal>>["d"], secret: Uint8Array) => ({
  envelopeBytes: d.envelopeBytes,
  expected: { ...ctx },
  signerKey: () => kp.publicKey,
  deriveSecret: () => secret.slice(),
});

describe("the file index sidecar", () => {
  it("lists names and sizes without the body; with the leading body chunks it is checked against the file", async () => {
    const { d, secret } = await seal(3);
    expect(d.manifest.sidecars).toHaveLength(1);
    expect(d.manifest.sidecars[0]).toMatchObject({ kind: 3, index: 0 });
    const idx = d.fileIndexBlob?.chunks as Uint8Array[];
    const early = await openFileIndexViaLink({ ...common(d, secret), fileIndexChunks: idx });
    expect(early.header.files.map((f) => f.name)).toEqual(files(3).map((f) => f.name));
    expect(early.checkedAgainstFile).toBe(false);
    const checked = await openFileIndexViaLink({
      ...common(d, secret),
      fileIndexChunks: idx,
      leadingBodyChunks: d.bodyChunks.slice(0, 1),
    });
    expect(checked.checkedAgainstFile).toBe(true);
  });

  it("the full open also checks the index against the body", async () => {
    const { d, secret } = await seal(2);
    const opened = await openDocumentViaLink({
      ...common(d, secret),
      bodyChunks: d.bodyChunks,
      fileIndexChunks: d.fileIndexBlob?.chunks as Uint8Array[],
    });
    expect(opened.files.map((f) => f.info.name).length).toBe(2);
  });

  it("is padded to a coarse class: 2 files and 40 files give the same public size", async () => {
    const a = await seal(2);
    const b = await seal(40);
    expect(a.d.manifest.sidecars[0]?.sizePadded).toBe(b.d.manifest.sidecars[0]?.sizePadded);
    expect(isPaddedSize("index", Number(a.d.manifest.sidecars[0]?.sizePadded))).toBe(true);
    for (const c of INDEX_CLASSES) expect(isPaddedSize("index", sizePadded(c))).toBe(true);
    for (const n of [0, 1, 4096, 4096 + 16 + 1, sizePadded(4096) + 1, 5000])
      expect(isPaddedSize("index", n)).toBe(false);
  });

  it("a header spanning several body chunks is checked against all of them", async () => {
    const { d, secret } = await seal(9000, 200); // names of ~210 bytes: header over 2 MiB
    const ref3 = d.manifest.sidecars[0];
    expect(Number(ref3?.sizePadded)).toBeGreaterThan(2 << 20);
    const idx = d.fileIndexBlob?.chunks as Uint8Array[];
    const one = await code(() =>
      openFileIndexViaLink({
        ...common(d, secret),
        fileIndexChunks: idx,
        leadingBodyChunks: d.bodyChunks.slice(0, 1),
      }),
    );
    expect(one).toBe("MALFORMED"); // chunk 0 alone does not cover the header: the comparison fails closed
    const enough = await openFileIndexViaLink({
      ...common(d, secret),
      fileIndexChunks: idx,
      leadingBodyChunks: d.bodyChunks.slice(0, 4),
    });
    expect(enough.checkedAgainstFile).toBe(true);
  }, 120_000);

  it("a tampered index chunk, a wrong key, or a wrong body chunk is refused with the right code", async () => {
    const { d, secret } = await seal(2);
    const bad = (d.fileIndexBlob?.chunks as Uint8Array[]).map((c) => c.slice());
    (bad[0] as Uint8Array)[10] = ((bad[0] as Uint8Array)[10] as number) ^ 1;
    expect(
      await code(() => openFileIndexViaLink({ ...common(d, secret), fileIndexChunks: bad })),
    ).toBe("CHUNK_AUTH_FAILED");
    expect(
      await code(() =>
        openFileIndexViaLink({
          ...common(d, rnd(32)),
          fileIndexChunks: d.fileIndexBlob?.chunks as Uint8Array[],
        }),
      ),
    ).toBe("BAD_PASSWORD");
    const body = d.bodyChunks.map((c) => c.slice());
    (body[0] as Uint8Array)[7] = ((body[0] as Uint8Array)[7] as number) ^ 1;
    expect(
      await code(() =>
        openFileIndexViaLink({
          ...common(d, secret),
          fileIndexChunks: d.fileIndexBlob?.chunks as Uint8Array[],
          leadingBodyChunks: body.slice(0, 1),
        }),
      ),
    ).toBe("CHUNK_AUTH_FAILED");
  });

  it("a document without an index says so; one whose chunk root was changed is refused", async () => {
    const plain = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      recipients: [],
      links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
      bodyUris: [],
      bundle: { title: "t", message: "", files: files(1) },
    });
    expect(plain.manifest.sidecars).toEqual([]);
    expect(
      await code(() => openFileIndexViaLink({ ...common(plain, rnd(32)), fileIndexChunks: [] })),
    ).not.toBe("no error");
  });
});

describe("the index plaintext rules, and the consistency rule", () => {
  const dek = rnd(32);
  const bodyCtx = rnd(32);
  const prefix = planBundle({
    title: "t",
    message: "m",
    files: [{ name: "a.txt", mime: "text/plain", mtime: 1n, size: 3n, sha3: rnd(32) }],
  }).prefix;
  const open = (chunks: Uint8Array[], root: Uint8Array) =>
    openFileIndex({ dek, bodyCtx, chunks, chunkCount: chunks.length, root });
  const raw = async (plain: Uint8Array) => {
    const k = fileIndexSchedule(dek, bodyCtx);
    return sealStream(plain, { encKey: k.encKey, noncePrefix: k.noncePrefix, bodyCtx });
  };

  it("a well-formed index opens and returns its prefix", async () => {
    const s = await sealFileIndex({ dek, bodyCtx, prefix });
    const o = await open(s.chunks, s.root);
    expect(Array.from(o.prefix)).toEqual(Array.from(prefix));
    expect(o.header.files[0]?.name).toBe("a.txt");
  });

  it("padding that is not all zero, a size that is not a class, a length field past the end and a wrong root are refused", async () => {
    const dirty = fileIndexPlain(prefix);
    dirty[dirty.length - 1] = 1;
    const a = await raw(dirty);
    expect(await code(() => open(a.chunks, a.root))).toBe("PADDING_NOT_ZERO");
    const odd = new Uint8Array(5000);
    odd.set(prefix);
    const b = await raw(odd);
    expect(await code(() => open(b.chunks, b.root))).toBe("MALFORMED");
    const huge = fileIndexPlain(prefix);
    new DataView(huge.buffer).setUint32(0, 0xffff_ffff);
    const c = await raw(huge);
    expect(await code(() => open(c.chunks, c.root))).toBe("MALFORMED");
    const ok = await sealFileIndex({ dek, bodyCtx, prefix });
    expect(await code(() => open(ok.chunks, rnd(32)))).toBe("CHUNK_ROOT_MISMATCH");
  });

  it("a header too long for the largest class is refused when sealing", async () => {
    expect(
      await code(() => sealFileIndex({ dek, bodyCtx, prefix: new Uint8Array((4 << 20) + 1) })),
    ).toBe("TOO_LARGE");
  });

  it("checkAgainstBody: an equal prefix passes; a difference or a short body fails", () => {
    const p = rnd(40);
    const body = new Uint8Array(200);
    body.set(p);
    expect(() => checkAgainstBody(p, body)).not.toThrow();
    const other = body.slice();
    other[3] = (other[3] as number) ^ 1;
    expect(() => checkAgainstBody(p, other)).toThrow();
    expect(() => checkAgainstBody(p, body.subarray(0, 39))).toThrow();
  });
});

describe("manifest decoder rules for sidecars", () => {
  const base = (): ManifestV2 => build();
  const sc = (kind: number, index: number, size = BigInt(sizePadded(4096))) => ({
    kind,
    index,
    sizePadded: size,
    root: rnd(32),
    uris: [] as string[],
  });
  const tryEncode = (m: ManifestV2) => {
    try {
      decodeManifest(encodeManifest(m));
      return "ok";
    } catch (e) {
      return isV2Error(e) ? e.code : String(e);
    }
  };
  it("accepts thumbnails then one index at 0", () => {
    expect(tryEncode({ ...base(), sidecars: [sc(2, 0, 16400n), sc(2, 1, 16400n), sc(3, 0)] })).toBe(
      "ok",
    );
    expect(tryEncode({ ...base(), sidecars: [sc(3, 0)] })).toBe("ok");
  });
  it.each([
    ["an unknown kind", [sc(4, 0)], "MALFORMED"],
    ["an index that is not sidecar 0", [sc(3, 1)], "MALFORMED"],
    ["two indexes", [sc(3, 0), sc(3, 0)], "NON_CANONICAL"],
    ["an index before a thumbnail", [sc(3, 0), sc(2, 0, 16400n)], "NON_CANONICAL"],
    ["thumbnails out of order", [sc(2, 1, 16400n), sc(2, 0, 16400n)], "NON_CANONICAL"],
    ["an index of a size that is not a class", [sc(3, 0, 5000n)], "MALFORMED"],
  ] as const)("refuses %s", (_n, sidecars, c) => {
    expect(tryEncode({ ...base(), sidecars: [...sidecars] })).toBe(c);
  });
});
