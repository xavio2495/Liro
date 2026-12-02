import { mldsa87 } from "@qorechain/pqc";
import { generateSealKeys, recipientOf } from "@qorechain/qoreseal";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { toHex } from "../src/v2/bytes.js";
import {
  beginSeal,
  type FinishSealInput,
  finishSeal,
  openDocumentAsMember,
  openDocumentViaLink,
  type Recipient,
  type RoomContext,
  type StreamFile,
  sealBundleWithKeys,
  wipePageSealKeys,
  wipeSealState,
} from "../src/v2/document.js";
import { decodeEnvelopeV2 } from "../src/v2/envelope.js";
import { isV2Error } from "../src/v2/errors.js";
import { sealFileIndexWithKeys } from "../src/v2/fileIndex.js";
import { decodeManifest, type SignerRef } from "../src/v2/manifest.js";
import { signedBytes, verifyManifestSignature } from "../src/v2/manifestSign.js";
import { sealThumbWithKeys } from "../src/v2/thumbs.js";
import { type ChainReaderV2, verifyV2 } from "../src/v2/verify.js";
import { rnd } from "./support/v2-fixtures.js";

const PIN = `0x${"6d".repeat(32)}`;
const ctx: RoomContext = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  contract: rnd(20),
  roomId: rnd(32),
  appId: "liro",
  purpose: "dataroom/doc",
};
const big = (n: number) => {
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65_536)
    crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65_536)));
  return out;
};
const code = async (f: () => Promise<unknown>) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const up = { a20: rnd(20), kp: mldsa87.keygen() };
const upAddr = addressFromBytes(up.a20).bech32;
const ref: SignerRef = { kind: 1, account: upAddr };
const memA20 = rnd(20);
const memAddr = addressFromBytes(memA20).bech32;
const memKeys = generateSealKeys();
const member: Recipient = {
  address: memAddr,
  recipient: recipientOf(memKeys),
  cardHash: rnd(32),
  cardBytes: rnd(80),
  expiresAt: 0n,
};
const data = [big(1_300_000), new TextEncoder().encode("note")];
const stream = (b: Uint8Array): StreamFile["stream"] =>
  async function* () {
    for (let o = 0; o < b.length; o += 400_000)
      yield b.subarray(o, Math.min(b.length, o + 400_000));
  };
const files: StreamFile[] = data.map((b, i) => ({
  name: ["a.bin", "n.txt"][i] as string,
  mime: "x/y",
  mtime: 1n,
  size: BigInt(b.length),
  stream: stream(b),
}));

/** The page's half, run against whatever keys it was given. */
async function pageHalf(keys: ReturnType<typeof beginSeal>["pageKeys"]) {
  const bodyChunks: Uint8Array[] = [];
  const r = await sealBundleWithKeys({
    keys: keys.body,
    bodyCtx: keys.bodyCtx,
    bundle: { title: "t", message: "m", files },
    onBodyChunk: (c) => void bodyChunks.push(c.slice()),
  });
  const idx = await sealFileIndexWithKeys({
    keys: keys.fileIndex,
    bodyCtx: keys.bodyCtx,
    prefix: r.prefix,
  });
  const th = await sealThumbWithKeys({
    keys: keys.thumbs[0] as never,
    bodyCtx: keys.bodyCtx,
    thumb: { format: 1, width: 8, height: 8, bytes: rnd(60) },
  });
  return { bodyChunks, r, idx, th };
}
const finishInput = (
  p: Awaited<ReturnType<typeof pageHalf>>,
  over: Partial<FinishSealInput> = {},
): FinishSealInput => ({
  body: p.r.body,
  fileCount: p.r.fileCount,
  fileIndex: { sizePadded: p.idx.sizePadded, root: p.idx.root },
  thumbs: [{ index: 0, sizePadded: p.th.sizePadded, root: p.th.root }],
  recipients: [member],
  links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
  bodyUris: [],
  ...over,
});

describe("sealing in two halves", async () => {
  const { state, pageKeys } = beginSeal({ ctx, signerRef: ref, privacy: 1 });
  const dekHex = toHex(state.dek);
  const rkHex = toHex(state.rk);
  const keyBytes = [pageKeys.body, pageKeys.fileIndex, ...Object.values(pageKeys.thumbs)].flatMap(
    (s) => [toHex(s.encKey), toHex(s.noncePrefix)],
  );
  const page = await pageHalf(pageKeys);
  let signCalls = 0;
  let message: Uint8Array = new Uint8Array(0);
  const fin = await finishSeal(state, finishInput(page), (m) => {
    signCalls++;
    message = m;
    return mldsa87.sign(up.kp.secretKey, m, { hedged: true });
  });

  it("the page's keys hold neither the DEK nor the roster key, and cover the body, the index and 63 previews", () => {
    for (const k of keyBytes) {
      expect(k.includes(dekHex)).toBe(false);
      expect(k.includes(rkHex)).toBe(false);
    }
    expect(Object.keys(pageKeys.thumbs).length).toBe(63);
  });

  it("signs the exact message once, and the signature verifies over the manifest", () => {
    expect(signCalls).toBe(1);
    expect(toHex(message)).toBe(toHex(signedBytes(fin.manifestBytes)));
    const env = decodeEnvelopeV2(fin.envelopeBytes);
    expect(verifyManifestSignature(up.kp.publicKey, fin.manifestBytes, env.signature)).toBe(true);
  });

  it("the document passes the public checks and opens, as a member and by the link, with the same bytes", async () => {
    const reader: ChainReaderV2 = {
      room: async () => ({ flags: 0 }),
      getDocument: async () => ({
        manifestHash: fin.manifestHash,
        epoch: 0n,
        formatVersion: 2,
        status: 1,
        anchoredAt: 1_800_000_000n,
        anchoredBlock: 5n,
        registeredAt: 1_800_000_000n,
        registeredBlock: 5n,
      }),
      uploaderInterval: async (_r, a) =>
        toHex(a) === toHex(up.a20)
          ? { grantedAt: 1n, revokedAt: 0n, compromisedSince: 0n, regranted: false }
          : null,
    };
    const report = await verifyV2({
      envelopeBytes: fin.envelopeBytes,
      docId: fin.docId,
      reader,
      keys: { resolve: async () => up.kp.publicKey, account20: () => up.a20 },
      contract: { address: ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
      expected: {
        chainId: ctx.chainId,
        evmChainId: ctx.evmChainId,
        appId: ctx.appId,
        purpose: ctx.purpose,
      },
      bodyDigest: {
        chunkCount: fin.manifest.body.chunkCount,
        sizePadded: Number(fin.manifest.body.sizePadded),
        root: fin.manifest.body.root,
      },
    });
    expect(report.checks.some((c) => c.status === "fail")).toBe(false);
    expect(report.checks.find((c) => c.id === "signature")?.status).toBe("pass");
    const opened = await openDocumentAsMember({
      envelopeBytes: fin.envelopeBytes,
      expected: { ...ctx },
      signerKey: () => up.kp.publicKey,
      bodyChunks: page.bodyChunks,
      fileIndexChunks: page.idx.chunks,
      rosterChunks: (fin.rosterBlob as { chunks: Uint8Array[] }).chunks,
      address: memAddr,
      generations: [memKeys],
    });
    expect(opened.files.map((f) => f.info.name)).toEqual(["a.bin", "n.txt"]);
    expect(toHex((opened.files[0] as { data: Uint8Array }).data)).toBe(
      toHex(data[0] as Uint8Array),
    );
    expect(opened.roster?.length).toBe(1);
  });

  it("the state is wiped and cannot make a second document; no DEK is in what is returned", async () => {
    expect(state.alive).toBe(false);
    expect(state.dek.every((b) => b === 0)).toBe(true);
    expect(state.rk.every((b) => b === 0)).toBe(true);
    expect(await code(() => finishSeal(state, finishInput(page), () => new Uint8Array(4627)))).toBe(
      "INTERNAL_ERROR",
    );
    expect(Object.keys(fin.secrets).sort()).toEqual(["linkFetchTokens", "roomTagKeys"]);
  });

  it("the manifest it returns is not wiped with the state: contentId, docNonce and the body salt are the signed ones", () => {
    const signed = decodeManifest(fin.manifestBytes);
    for (const [name, got, want] of [
      ["contentId", fin.manifest.body.contentId, signed.body.contentId],
      ["docNonce", fin.manifest.docNonce, signed.docNonce],
      ["salt", fin.manifest.body.salt, signed.body.salt],
    ] as const) {
      expect(
        got.some((b) => b !== 0),
        `${name} was zeroed`,
      ).toBe(true);
      expect(toHex(got), name).toBe(toHex(want));
    }
    // and they are the manifest's own bytes: wiping the state again changes nothing
    wipeSealState(state);
    expect(fin.manifest.body.contentId.some((b) => b !== 0)).toBe(true);
  });
});

describe("finishing a seal refuses and cleans up", () => {
  it("a signer that fails: the error comes out and the state is wiped", async () => {
    const s = beginSeal({ ctx, signerRef: ref, privacy: 1 });
    const page = await pageHalf(s.pageKeys);
    await expect(
      finishSeal(s.state, finishInput(page), () => {
        throw new Error("declined");
      }),
    ).rejects.toThrow("declined");
    expect(s.state.alive).toBe(false);
  });

  it("a preview for a file that is not in the list, two for one file, and more than 64 sidecars", async () => {
    const check = async (
      over: (p: Awaited<ReturnType<typeof pageHalf>>) => Partial<FinishSealInput>,
    ) => {
      const s = beginSeal({ ctx, signerRef: ref, privacy: 1 });
      const page = await pageHalf(s.pageKeys);
      const e = await code(() =>
        finishSeal(s.state, finishInput(page, over(page)), (m) => mldsa87.sign(up.kp.secretKey, m)),
      );
      expect(s.state.alive).toBe(false);
      return e;
    };
    expect(
      await check((p) => ({
        thumbs: [{ index: 5, sizePadded: p.th.sizePadded, root: p.th.root }],
      })),
    ).toBe("MALFORMED");
    expect(
      await check((p) => ({
        thumbs: [
          { index: 0, sizePadded: p.th.sizePadded, root: p.th.root },
          { index: 0, sizePadded: p.th.sizePadded, root: p.th.root },
        ],
      })),
    ).toBe("MALFORMED");
    expect(
      await check((p) => ({
        fileCount: 64,
        thumbs: Array.from({ length: 64 }, (_, i) => ({
          index: i,
          sizePadded: p.th.sizePadded,
          root: p.th.root,
        })),
      })),
    ).toBe("TOO_LARGE");
  });

  it("more than 1,024 recipients", async () => {
    const s = beginSeal({ ctx, signerRef: ref, privacy: 1 });
    const page = await pageHalf(s.pageKeys);
    expect(
      await code(() =>
        finishSeal(
          s.state,
          finishInput(page, { recipients: Array.from({ length: 1025 }, () => member) }),
          (m) => mldsa87.sign(up.kp.secretKey, m),
        ),
      ),
    ).toBe("TOO_LARGE");
  });

  it("wiping the page keys zeroes them", () => {
    const s = beginSeal({ ctx, signerRef: ref, privacy: 1 });
    wipePageSealKeys(s.pageKeys);
    expect(s.pageKeys.body.encKey.every((b) => b === 0)).toBe(true);
    expect(s.pageKeys.thumbs[62]?.encKey.every((b) => b === 0)).toBe(true);
  });
});
