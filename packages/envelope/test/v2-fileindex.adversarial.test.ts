import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { planBundle } from "../src/v2/bundle.js";
import { W } from "../src/v2/codec.js";
import {
  openDocumentViaLink,
  openFileIndexViaLink,
  type RoomContext,
  sealDocumentV2,
} from "../src/v2/document.js";
import { encodeEnvelopeV2 } from "../src/v2/envelope.js";
import { isV2Error } from "../src/v2/errors.js";
import { openFileIndex, sealFileIndex } from "../src/v2/fileIndex.js";
import { bodyCtx as makeBodyCtx, docCtx as makeDocCtx } from "../src/v2/ids.js";
import { unwrapLink } from "../src/v2/links.js";
import { encodeManifest, type SignerRef, signerHash } from "../src/v2/manifest.js";
import { signManifest } from "../src/v2/manifestSign.js";
import { fileIndexSchedule } from "../src/v2/schedule.js";
import { sealStream } from "../src/v2/stream.js";
import { rnd } from "./support/v2-fixtures.js";

// The file index is signed by the sender but only PROVISIONAL until it is checked against the body. A malicious sender can
// sign an index that lists other files than the body holds, or put hostile bytes in the header; the opener must catch both
// with typed errors, quickly, without allocating what the header claims.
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
const code = async (f: () => Promise<unknown> | unknown) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : `untyped: ${String(e)}`;
  }
};

describe("a signed index that lists other files than the body holds", () => {
  it("is shown as provisional without the body, refused once the leading body chunks are checked, and refused by the full open", async () => {
    const secret = rnd(32);
    const d = await sealDocumentV2({
      ctx,
      signer: { ref, secretKey: kp.secretKey },
      privacy: 1,
      recipients: [],
      links: [{ mode: 1, secret, expiresAt: 0n }],
      bodyUris: [],
      fileIndex: true,
      bundle: {
        title: "t",
        message: "m",
        files: [
          {
            name: "report.pdf",
            mime: "application/pdf",
            mtime: 1n,
            data: new TextEncoder().encode("%PDF"),
          },
        ],
      },
    });
    const m = d.manifest;
    const dctx = makeDocCtx({
      chainId: m.chainId,
      evmChainId: Number(m.evmChainId),
      contract: m.contract,
      roomId: m.roomId,
      docNonce: m.docNonce,
      epoch: m.epoch,
      signerHash: signerHash(m.signer),
      memberRoot: m.memberRoot,
      bodyCommit: m.bodyCommit,
      privacyMode: m.privacyMode,
      prevManifestHash: m.prevManifestHash,
    });
    const rec = m.links[0] as NonNullable<(typeof m.links)[number]>;
    const dek = await unwrapLink(secret, dctx, rec.linkId, rec.wrap);
    const bctx = makeBodyCtx({
      chainId: m.chainId,
      evmChainId: Number(m.evmChainId),
      contract: m.contract,
      roomId: m.roomId,
      docNonce: m.docNonce,
      contentId: m.body.contentId,
      bodyAuthor: m.body.bodyAuthor,
      appId: m.appId,
      purpose: m.purpose,
    });
    const lie = planBundle({
      title: "t",
      message: "m",
      files: [{ name: "invoice.pdf", mime: "application/pdf", mtime: 1n, size: 4n, sha3: rnd(32) }],
    }).prefix;
    const alt = await sealFileIndex({ dek, bodyCtx: bctx, prefix: lie });
    const manifestBytes = encodeManifest({
      ...m,
      sidecars: [
        { kind: 3, index: 0, sizePadded: BigInt(alt.sizePadded), root: alt.root, uris: [] },
      ],
    });
    const envelopeBytes = encodeEnvelopeV2({
      manifestBytes,
      signature: signManifest(kp.secretKey, manifestBytes),
      trailer: [],
    });
    const common = {
      envelopeBytes,
      expected: { ...ctx },
      signerKey: () => kp.publicKey,
      deriveSecret: () => secret.slice(),
    };
    // the index alone: the lie is readable, and it is NOT marked as checked
    const early = await openFileIndexViaLink({ ...common, fileIndexChunks: alt.chunks });
    expect(early.header.files[0]?.name).toBe("invoice.pdf");
    expect(early.checkedAgainstFile).toBe(false);
    // with the first body chunk the lie is refused
    expect(
      await code(() =>
        openFileIndexViaLink({
          ...common,
          fileIndexChunks: alt.chunks,
          leadingBodyChunks: d.bodyChunks.slice(0, 1),
        }),
      ),
    ).toBe("MALFORMED");
    // and the full open refuses the document
    expect(
      await code(() =>
        openDocumentViaLink({ ...common, bodyChunks: d.bodyChunks, fileIndexChunks: alt.chunks }),
      ),
    ).toBe("MALFORMED");
  }, 120_000);
});

describe("hostile bytes inside an otherwise well-formed index", () => {
  const dek = rnd(32);
  const bodyCtx = rnd(32);
  const CLASS = 4096;
  const raw = async (header: Uint8Array) => {
    const plain = new Uint8Array(CLASS);
    new DataView(plain.buffer).setUint32(0, header.length);
    plain.set(header, 4);
    const k = fileIndexSchedule(dek, bodyCtx);
    return sealStream(plain, { encKey: k.encKey, noncePrefix: k.noncePrefix, bodyCtx });
  };
  const open = async (header: Uint8Array) => {
    const s = await raw(header);
    return openFileIndex({
      dek,
      bodyCtx,
      chunks: s.chunks,
      chunkCount: s.chunks.length,
      root: s.root,
    });
  };
  const header = (name: string, count = 1) => {
    const w = new W().str("LIRO-BUNDLE/1").str("t").str("m").u32(count);
    if (count === 1)
      w.str(name).str("text/plain").u64(3n).u64(1n).u64(0n).fixed(rnd(32), 32, "sha3");
    return w.done();
  };

  it("control: a hand-built well-formed header opens", async () => {
    expect((await open(header("a.txt"))).header.files[0]?.name).toBe("a.txt");
  });

  it.each([
    ["a parent directory", "../etc/passwd"],
    ["a path separator", "a/b.txt"],
    ["a backslash", "a\\b.txt"],
    ["a NUL", "a\u0000b.txt"],
    ["a control character", "a\u0007b.txt"],
    ["a name that is not NFC", "é.txt"],
    ["an empty name", ""],
    ["a name over 255 bytes", `${"x".repeat(256)}.txt`],
  ])("refuses a file name with %s", async (_n, name) => {
    const c = await code(() => open(header(name)));
    expect(c, name).not.toBe("no error");
    expect(c.startsWith("untyped")).toBe(false);
  });

  it("a header that claims 4 billion files stops with a typed error, quickly, without allocating them", async () => {
    const t0 = performance.now();
    const c = await code(() => open(header("", 0xffff_ffff)));
    expect(c.startsWith("untyped") || c === "no error").toBe(false);
    expect(performance.now() - t0).toBeLessThan(2000);
  });

  it("a header that claims 100,000 files but holds one is refused", async () => {
    const w = new W().str("LIRO-BUNDLE/1").str("t").str("m").u32(100_000);
    w.str("a.txt").str("text/plain").u64(3n).u64(1n).u64(0n).fixed(rnd(32), 32, "sha3");
    const c = await code(() => open(w.done()));
    expect(c.startsWith("untyped") || c === "no error").toBe(false);
  });
});
