import { mldsa87 } from "@qorechain/pqc";
import { generateSealKeys, recipientOf } from "@qorechain/qoreseal";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { toHex } from "../src/v2/bytes.js";
import {
  type BodySink,
  chunksOfFile,
  openBodyStreamingWithKeys,
  openDocumentAsMember,
  openFileListWithKeys,
  openFileWithKeys,
  openThumbnailsWithKeys,
  type Recipient,
  type RoomContext,
  sealDocumentV2,
  unwrapForPage,
  wipePageKeys,
} from "../src/v2/document.js";
import { memberKeyHash } from "../src/v2/entries.js";
import { isV2Error } from "../src/v2/errors.js";
import type { SignerRef } from "../src/v2/manifest.js";
import { leafHash, memberCommit } from "../src/v2/members.js";
import { openRosterWithKeys } from "../src/v2/roster.js";
import { memberFetchToken } from "../src/v2/schedule.js";
import type { ChainReaderV2, VerifyInputV2 } from "../src/v2/verify.js";
import { rnd } from "./support/v2-fixtures.js";

const PIN = `0x${"6d".repeat(32)}`;
const T0 = 1_800_000_000n;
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

const uploader = { a20: rnd(20), kp: mldsa87.keygen() };
const uploaderAddr = addressFromBytes(uploader.a20).bech32;
const ref: SignerRef = { kind: 1, account: uploaderAddr };
const memberA20 = rnd(20);
const memberAddr = addressFromBytes(memberA20).bech32;
const memberKeys = generateSealKeys();
const member: Recipient = {
  address: memberAddr,
  recipient: recipientOf(memberKeys),
  cardHash: rnd(32),
  cardBytes: rnd(80),
  expiresAt: 0n,
};
const files = [
  { name: "a.bin", mime: "x/y", mtime: 1n, data: big(1_200_000) },
  { name: "b.txt", mime: "text/plain", mtime: 2n, data: new TextEncoder().encode("second") },
];
const names = ["a.bin", "b.txt"];

async function setup() {
  const d = await sealDocumentV2({
    ctx,
    signer: { ref, secretKey: uploader.kp.secretKey },
    privacy: 1,
    recipients: [member],
    bodyUris: [],
    fileIndex: true,
    thumbnails: [{ index: 0, thumb: { format: 1, width: 10, height: 10, bytes: rnd(100) } }],
    bundle: { title: "t", message: "m", files },
  });
  const reader: ChainReaderV2 = {
    room: async () => ({ flags: 0 }),
    getDocument: async () => ({
      manifestHash: d.manifestHash,
      epoch: 0n,
      formatVersion: 2,
      status: 1,
      anchoredAt: T0,
      anchoredBlock: 450n,
      registeredAt: T0,
      registeredBlock: 450n,
    }),
    uploaderInterval: async (_r, a) =>
      toHex(a) === toHex(uploader.a20)
        ? { grantedAt: 1n, revokedAt: 0n, compromisedSince: 0n, regranted: false }
        : null,
  };
  const input: VerifyInputV2 & { address: string; generations: (typeof memberKeys)[] } = {
    envelopeBytes: d.envelopeBytes,
    docId: d.docId,
    reader,
    keys: { resolve: async () => uploader.kp.publicKey, account20: () => uploader.a20 },
    contract: { address: ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
    expected: {
      chainId: ctx.chainId,
      evmChainId: ctx.evmChainId,
      appId: ctx.appId,
      purpose: ctx.purpose,
    },
    address: memberAddr,
    generations: [memberKeys],
  };
  return { d, input };
}
const sink = () => {
  const got: Uint8Array[][] = [];
  const s: BodySink = {
    onHeader: (h) => void h.files.forEach(() => got.push([])),
    onData: (i, p) => void (got[i] as Uint8Array[]).push(p.slice()),
  };
  const bytes = (i: number) => {
    const parts = got[i] as Uint8Array[];
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return out;
  };
  return { s, bytes };
};

describe("unwrapForPage: the signer opens the entry and hands the page schedules, never the DEK", async () => {
  const { d, input } = await setup();
  const u = await unwrapForPage(input);

  it("returns the public report, the manifest, the body context and the commitment, and the schedules of this one document", () => {
    expect(u.report.checks.some((c) => c.status === "fail")).toBe(false);
    expect(toHex(u.bodyCommit)).toBe(toHex(d.manifest.bodyCommit));
    expect(u.keys.body.encKey.length).toBe(32);
    expect(u.keys.body.noncePrefix.length).toBe(7);
    expect(u.keys.fileIndex).toBeDefined();
    expect(Object.keys(u.keys.thumbs)).toEqual(["0"]);
    expect(u.keys.roster).toBeDefined();
  });

  it("contains nothing that equals, or contains, the DEK or the roster key", () => {
    const secrets = [d.secrets.dek, d.secrets.rk].map(toHex);
    const all = [u.keys.body, u.keys.fileIndex, u.keys.roster, ...Object.values(u.keys.thumbs)];
    for (const s of all)
      for (const part of [s?.encKey, s?.noncePrefix])
        for (const secret of secrets)
          expect(toHex(part ?? new Uint8Array()).includes(secret)).toBe(false);
  });

  it("returns the member's own leaf: the kind-1 leaf over the entry that was opened, and one of the manifest's leaves", async () => {
    expect(u.memberLeaf.length).toBe(32);
    expect(u.manifest.leaves.some((l) => toHex(l) === toHex(u.memberLeaf))).toBe(true);
    // recomputed here from the roster the sender sealed (salt, expiry) and the member's own keys, card hash and account
    const roster = await openRosterWithKeys({
      keys: u.keys.roster as never,
      chunks: (d.rosterBlob as { chunks: Uint8Array[] }).chunks,
      bodyCtx: u.bodyCtx,
      chunkCount: 1,
      chunkRoot: u.manifest.roster.root,
      expectedRosterRoot: u.manifest.rosterRoot,
    });
    const mine = roster.find((r) => toHex(r.leafHash) === toHex(u.memberLeaf));
    expect(mine).toBeDefined();
    const recomputed = leafHash(
      1,
      memberCommit(
        (mine as { salt: Uint8Array }).salt,
        memberAddr,
        memberKeyHash(memberKeys.mlkemPublicKey, memberKeys.x25519PublicKey as Uint8Array),
        member.cardHash,
      ),
      (mine as { expiresAt: bigint }).expiresAt,
      memberA20,
    );
    expect(toHex(recomputed)).toBe(toHex(u.memberLeaf));
    // another account's data gives another leaf: the leaf is bound to this member, not to the document alone
    expect(
      toHex(
        leafHash(
          1,
          memberCommit(
            (mine as { salt: Uint8Array }).salt,
            memberAddr,
            memberKeyHash(memberKeys.mlkemPublicKey, memberKeys.x25519PublicKey as Uint8Array),
            rnd(32),
          ),
          0n,
          memberA20,
        ),
      ),
    ).not.toBe(toHex(u.memberLeaf));
  });

  it("the leaf is stable and is not a secret: the same member opening twice gets the same value", async () => {
    const again = await unwrapForPage(input);
    expect(toHex(again.memberLeaf)).toBe(toHex(u.memberLeaf));
    wipePageKeys(again.keys);
    expect(toHex(again.memberLeaf)).toBe(toHex(u.memberLeaf)); // wiping the keys does not touch it
  });

  it("hands the page the member fetch token, derived from the DEK and the content id, which is not the DEK", () => {
    const want = memberFetchToken(d.secrets.dek, d.manifest.body.contentId);
    expect(toHex(u.keys.memberFetchToken ?? new Uint8Array())).toBe(toHex(want));
    expect(toHex(u.keys.memberFetchToken ?? new Uint8Array())).not.toBe(toHex(d.secrets.dek));
    expect(u.keys.memberFetchToken?.length).toBe(32);
  });

  it("opens the same document as a member, byte for byte, from the page side with keys only", async () => {
    const memberOpen = await openDocumentAsMember({
      envelopeBytes: d.envelopeBytes,
      expected: { ...ctx },
      signerKey: () => uploader.kp.publicKey,
      bodyChunks: d.bodyChunks,
      address: memberAddr,
      generations: [memberKeys],
    });
    const k = sink();
    const r = await openBodyStreamingWithKeys({
      keys: u.keys.body,
      bodyCtx: u.bodyCtx,
      manifest: u.manifest,
      bodyChunks: d.bodyChunks,
      sink: k.s,
    });
    expect(r.header.files.map((f) => f.name)).toEqual(names);
    for (let i = 0; i < files.length; i++)
      expect(toHex(k.bytes(i))).toBe(toHex((memberOpen.files[i] as { data: Uint8Array }).data));
  });

  it("lists files from the index, checks them against the body's first chunk, and opens one file alone", async () => {
    const list = await openFileListWithKeys({
      manifest: u.manifest,
      bodyCtx: u.bodyCtx,
      fileIndexKeys: u.keys.fileIndex as never,
      fileIndexChunks: d.fileIndexBlob?.chunks as Uint8Array[],
      bodyKeys: u.keys.body,
      leadingBodyChunks: d.bodyChunks.slice(0, 1),
    });
    expect(list.header.files.map((f) => f.name)).toEqual(names);
    expect(list.checkedAgainstFile).toBe(true);
    const r = chunksOfFile(list.header, list.prefixLength, 1, {
      chunkCount: u.manifest.body.chunkCount,
      sizePadded: Number(u.manifest.body.sizePadded),
    });
    const out: Uint8Array[] = [];
    await openFileWithKeys({
      keys: u.keys.body,
      bodyCtx: u.bodyCtx,
      manifest: u.manifest,
      list,
      fileIndex: 1,
      chunks: d.bodyChunks.slice(r.firstChunk, r.lastChunk + 1),
      onData: (p) => void out.push(p.slice()),
    });
    expect(new TextDecoder().decode(out[0])).toBe("second");
  });

  it("opens previews and the roster with their schedules", async () => {
    const t = await openThumbnailsWithKeys({
      manifest: u.manifest,
      bodyCtx: u.bodyCtx,
      thumbKeys: u.keys.thumbs,
      fileCount: 2,
      chunksFor: async (i) => d.thumbBlobs?.find((x) => x.index === i)?.chunks ?? null,
    });
    expect([...t.thumbs.keys()]).toEqual([0]);
    const roster = await openRosterWithKeys({
      keys: u.keys.roster as never,
      chunks: (d.rosterBlob as { chunks: Uint8Array[] }).chunks,
      bodyCtx: u.bodyCtx,
      chunkCount: 1,
      chunkRoot: u.manifest.roster.root,
      expectedRosterRoot: u.manifest.rosterRoot,
    });
    expect(roster.length).toBe(1);
  });

  it("opens nothing of another document: the same keys fail on another document's chunks", async () => {
    const other = await sealDocumentV2({
      ctx,
      signer: { ref, secretKey: uploader.kp.secretKey },
      privacy: 1,
      recipients: [member],
      bodyUris: [],
      bundle: { title: "t", message: "m", files },
    });
    expect(
      await code(() =>
        openBodyStreamingWithKeys({
          keys: u.keys.body,
          bodyCtx: u.bodyCtx,
          manifest: u.manifest,
          bodyChunks: other.bodyChunks,
          sink: sink().s,
        }),
      ),
    ).toBe("CHUNK_AUTH_FAILED");
  });

  it("wipePageKeys zeroes every schedule", async () => {
    const fresh = await unwrapForPage(input);
    wipePageKeys(fresh.keys);
    const all = [
      fresh.keys.body,
      fresh.keys.fileIndex,
      fresh.keys.roster,
      ...Object.values(fresh.keys.thumbs),
    ];
    for (const s of all) expect(s?.encKey.every((b) => b === 0)).toBe(true);
    expect(fresh.keys.memberFetchToken?.every((b) => b === 0)).toBe(true);
  });
});

describe("unwrapForPage refuses", () => {
  it("a document that fails the public checks, naming the failed checks", async () => {
    const { input } = await setup();
    let err: unknown;
    try {
      await unwrapForPage({ ...input, docId: rnd(32) });
    } catch (e) {
      err = e;
    }
    expect(isV2Error(err) && err.code).toBe("VERIFY_FAILED");
    expect(isV2Error(err) && (err.detail?.failed?.length ?? 0) > 0).toBe(true);
    const noRoom = { ...input, reader: { ...input.reader, getDocument: async () => null } };
    expect(await code(() => unwrapForPage(noRoom))).toBe("VERIFY_FAILED");
  });

  it("an account that is not a recipient", async () => {
    const { input } = await setup();
    const stranger = generateSealKeys();
    expect(
      await code(() =>
        unwrapForPage({
          ...input,
          address: addressFromBytes(rnd(20)).bech32,
          generations: [stranger],
        }),
      ),
    ).toBe("MEMBER_BINDING_FAILED");
  });
});
