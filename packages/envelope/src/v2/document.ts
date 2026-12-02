// Sealing and opening a whole document (SPEC-ENVELOPE-V2): assemble the bundle, the body, the member tree, the entries
// (real and dummy), the links, the roster and the signed manifest into an envelope; and open one as a member or as a link
// holder. The order of derivation has no cycle: leaves need only commitments; the root gives docCtx; docCtx gives the wraps.
import { sha3_256 } from "@noble/hashes/sha3.js";
import { mldsa87 } from "@qorechain/pqc";
import type { SealKeyPair, SealRecipient } from "@qorechain/qoreseal";
import { qorToEvmAddress } from "../encoding.js";
import {
  type KeySchedule,
  openBody,
  openBodyWithKeys,
  openByteRange,
  openByteRangeWithKeys,
  openLeadingChunks,
  openLeadingChunksWithKeys,
  sealBody,
} from "./body.js";
import {
  type BundleInput,
  decodeBundle,
  decodeBundlePrefix,
  encodeBundle,
  planBundle,
  sha3OfStream,
} from "./bundle.js";
import { concat, equalCt, fromHex, wipe } from "./bytes.js";
import {
  dummyEntry,
  type EntryPlaintext,
  entryTag,
  findMyEntry,
  memberKeyHash,
  randomTag,
  sealEntry,
  validateEntry,
} from "./entries.js";
import { decodeEnvelopeV2, encodeEnvelopeV2, type TrailerItem } from "./envelope.js";
import { V2Error } from "./errors.js";
import {
  checkAgainstBody,
  openFileIndex,
  openFileIndexWithKeys,
  sealFileIndex,
} from "./fileIndex.js";
import { docIdEpoch0, bodyCtx as makeBodyCtx, docCtx as makeDocCtx } from "./ids.js";
import { linkFetchToken, unwrapLink, wrapLink } from "./links.js";
import {
  BUCKETS,
  decodeManifest,
  encodeManifest,
  type LinkRecord,
  type ManifestV2,
  type MemberRecord,
  manifestHashOfBytes,
  type SignerRef,
  signerHash,
} from "./manifest.js";
import { signedBytes, verifyManifestSignature } from "./manifestSign.js";
import {
  compareLeaves,
  dummyCommit,
  leafHash,
  linkCommit,
  memberCommit,
  memberRootCommitment,
  padLeaves,
} from "./members.js";
import { CHUNK_SIZE, padme } from "./padding.js";
import {
  decodeRoster,
  encodeRoster,
  openRoster,
  type RosterRecord,
  rosterRoot,
  sealRoster,
} from "./roster.js";
import {
  bodySchedule,
  checkBodyCommit,
  fileIndexSchedule,
  memberFetchToken,
  rosterKeyCommit as rkCommit,
  rosterSchedule,
  thumbnailSchedule,
} from "./schedule.js";
import { sealBodyStreaming, sealBodyStreamingWithKeys } from "./streamSeal.js";
import { openThumb, openThumbWithKeys, sealThumb, type Thumb } from "./thumbs.js";
import { type VerifyInputV2, type VerifyReportV2, verifyV2 } from "./verify.js";

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
/** The 20 bytes of an account, derived from its `qor1` address (the same 20 bytes the contract sees); never supplied separately. */
const account20Of = (address: string): Uint8Array => fromHex(qorToEvmAddress(address).slice(2));
const ZERO32 = new Uint8Array(32);

export interface RoomContext {
  chainId: string;
  evmChainId: number;
  contract: Uint8Array;
  roomId: Uint8Array;
  appId: string;
  purpose: string;
}

export interface Recipient {
  address: string;
  recipient: SealRecipient;
  cardHash: Uint8Array;
  /** Canonical card v2 bytes, for the roster. */
  cardBytes: Uint8Array;
  expiresAt: bigint;
  /** The room tag key the sender already holds for this member; a fresh one is made for a first contact. */
  roomTagKey?: Uint8Array;
}

export interface LinkSpec {
  mode: 1 | 2 | 3;
  /** The link secret s, derived by the caller (so the Argon2 profile is the caller's choice and test profiles stay out of here). */
  secret: Uint8Array;
  expiresAt: bigint;
  argon2?: { mKiB: number; t: number; p: number; salt: Uint8Array };
}

export interface SealDocumentV2Input {
  ctx: RoomContext;
  signer: { ref: SignerRef; secretKey: Uint8Array };
  privacy: 0 | 1;
  bundle: BundleInput;
  recipients: Recipient[];
  links?: LinkSpec[];
  bodyUris: string[];
  rosterUris?: string[];
  /** Epoch 0 by default. A later version carries the epoch-0 docId, the previous hash and (for an unchanged body) the same content. */
  prior?: { epoch: bigint; docId: Uint8Array; prevManifestHash: Uint8Array; docNonce: Uint8Array };
  chunkSize?: number;
  trailer?: TrailerItem[];
  /** Also publish the file list as a small sidecar (SPEC-ENVELOPE-V2 §6.1), so a page can list names before the body. */
  fileIndex?: boolean;
  /** Previews of files, by the file's index in the bundle (SPEC-ENVELOPE-V2 §6.2). At most one per file. */
  thumbnails?: Array<{ index: number; thumb: Thumb }>;
  sidecarUris?: string[];
}

export interface SealedDocumentV2 {
  envelopeBytes: Uint8Array;
  manifest: ManifestV2;
  manifestBytes: Uint8Array;
  manifestHash: Uint8Array;
  docId: Uint8Array;
  bodyChunks: Uint8Array[];
  /** Sealed (hidden roster) or the plain bytes (open roster); absent when the document has no roster. */
  rosterBlob?: { chunks: Uint8Array[] } | { plain: Uint8Array };
  /** The file index sidecar's ciphertext chunks, when one was made. */
  fileIndexBlob?: { chunks: Uint8Array[] };
  /** The preview sidecars' ciphertext, in manifest order (ascending file index). */
  thumbBlobs?: Array<{ index: number; chunks: Uint8Array[] }>;
  /** The secrets the sender keeps: they let it re-wrap links and find its members' tags next time. */
  secrets: {
    dek: Uint8Array;
    rk: Uint8Array;
    roomTagKeys: Map<string, Uint8Array>;
    linkFetchTokens: Uint8Array[];
  };
}

const bucketFor = (n: number): number => {
  const b = BUCKETS.find((x) => x >= Math.max(n, 1));
  if (!b) throw new V2Error("TOO_LARGE", "too many recipients for one document");
  return b;
};

/** What sealing a body produced, whether it was held in memory or written out chunk by chunk. */
interface BodyOut {
  chunkCount: number;
  sizePadded: number;
  root: Uint8Array;
  indexHash: Uint8Array;
  bodyCommit: Uint8Array;
  /** Empty when the chunks went to a sink. */
  chunks: Uint8Array[];
  /** `u32 headerLen ‖ header`: what the file index repeats. */
  prefix: Uint8Array;
  fileCount: number;
}
type BodyMaker = (dek: Uint8Array, bodyCtx: Uint8Array, salt16: Uint8Array) => Promise<BodyOut>;

export async function sealDocumentV2(i: SealDocumentV2Input): Promise<SealedDocumentV2> {
  return sealCore(i, async (dek, ctx, salt16) => {
    const { plaintext } = encodeBundle(i.bundle);
    const b = await sealBody({
      dek,
      bodyCtx: ctx,
      salt16,
      plaintext,
      ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
    });
    return {
      chunkCount: b.chunks.length,
      sizePadded: b.chunks.reduce((n, c) => n + c.length, 0),
      root: b.root,
      indexHash: b.indexHash,
      bodyCommit: b.bodyCommit,
      chunks: b.chunks,
      prefix: plaintext.subarray(
        0,
        4 + new DataView(plaintext.buffer, plaintext.byteOffset).getUint32(0),
      ),
      fileCount: i.bundle.files.length,
    };
  });
}

/** A file that is read when it is needed, not held: `stream()` is called once to hash it and once to seal it. */
export interface StreamFile {
  name: string;
  mime: string;
  mtime: bigint;
  size: bigint;
  stream: () => AsyncIterable<Uint8Array>;
}
export interface StreamBundle {
  title: string;
  message: string;
  files: StreamFile[];
}
export interface SealDocumentStreamingInput extends Omit<SealDocumentV2Input, "bundle"> {
  bundle: StreamBundle;
  /** Receives each ciphertext chunk of the body in order (write it to disk, upload it). A throw stops the seal. */
  onBodyChunk: (ciphertext: Uint8Array, index: number) => void | Promise<void>;
}

/**
 * Seals a document whose files are not in memory: each file is hashed (for the bundle header), then read again while the body
 * is encrypted one chunk at a time. Memory is a few chunks whatever the size. The returned document has no `bodyChunks`: they
 * went to `onBodyChunk`. A file that changes between the two reads is refused.
 */
export async function sealDocumentV2Streaming(
  i: SealDocumentStreamingInput,
): Promise<SealedDocumentV2> {
  return sealCore(i, async (dek, ctx, salt16) => {
    const r = await sealBundleStream(i.bundle, i.onBodyChunk, i.chunkSize, async (a) => {
      const x = await sealBodyStreaming({ dek, bodyCtx: ctx, salt16, ...a });
      return x;
    });
    return { ...r, chunks: [] };
  });
}

/**
 * Hashes each file, plans the bundle, then reads the files again while a sealing function encrypts them chunk by chunk.
 * Shared by the all-in-one seal and by the page, which seals with key schedules it was handed.
 */
async function sealBundleStream(
  bundle: StreamBundle,
  onBodyChunk: (ciphertext: Uint8Array, index: number) => void | Promise<void>,
  chunkSize: number | undefined,
  seal: (a: {
    prefix: Uint8Array;
    files: AsyncIterable<Uint8Array>;
    dataLength: number;
    paddedLength: number;
    onChunk: (ciphertext: Uint8Array, index: number) => void | Promise<void>;
    chunkSize?: number;
  }) => Promise<{
    chunkCount: number;
    sizePadded: number;
    root: Uint8Array;
    indexHash: Uint8Array;
    bodyCommit?: Uint8Array;
  }>,
) {
  const sha3s: Uint8Array[] = [];
  for (const f of bundle.files) sha3s.push(await sha3OfStream(f.stream()));
  const plan = planBundle({
    title: bundle.title,
    message: bundle.message,
    files: bundle.files.map((f, k) => ({
      name: f.name,
      mime: f.mime,
      mtime: f.mtime,
      size: f.size,
      sha3: sha3s[k] as Uint8Array,
    })),
  });
  async function* all() {
    for (let k = 0; k < bundle.files.length; k++) {
      const f = bundle.files[k] as StreamFile;
      const h = sha3_256.create();
      for await (const piece of f.stream()) {
        h.update(piece);
        yield piece;
      }
      if (!equalCt(h.digest(), sha3s[k] as Uint8Array))
        throw new V2Error("MALFORMED", "a file changed while it was being sealed");
    }
  }
  const r = await seal({
    prefix: plan.prefix,
    files: all(),
    dataLength: Number(bundle.files.reduce((n, f) => n + f.size, 0n)),
    paddedLength: plan.paddedLength,
    onChunk: onBodyChunk,
    ...(chunkSize !== undefined ? { chunkSize } : {}),
  });
  return {
    chunkCount: r.chunkCount,
    sizePadded: r.sizePadded,
    root: r.root,
    indexHash: r.indexHash,
    bodyCommit: r.bodyCommit ?? new Uint8Array(32),
    prefix: plan.prefix,
    fileCount: bundle.files.length,
  };
}

/**
 * The page's half of a seal: with the key schedule of a body it was handed (never the DEK), hash and encrypt the files chunk
 * by chunk into `onBodyChunk` and return what the signer needs to finish the manifest (chunk count, size, root, index hash),
 * plus the bundle prefix for the file index.
 */
export async function sealBundleWithKeys(i: {
  keys: KeySchedule;
  bodyCtx: Uint8Array;
  bundle: StreamBundle;
  onBodyChunk: (ciphertext: Uint8Array, index: number) => void | Promise<void>;
  chunkSize?: number;
}): Promise<{
  body: { chunkCount: number; sizePadded: number; root: Uint8Array; indexHash: Uint8Array };
  prefix: Uint8Array;
  fileCount: number;
}> {
  const r = await sealBundleStream(i.bundle, i.onBodyChunk, i.chunkSize, (a) =>
    sealBodyStreamingWithKeys({ keys: i.keys, bodyCtx: i.bodyCtx, ...a }),
  );
  return {
    body: {
      chunkCount: r.chunkCount,
      sizePadded: r.sizePadded,
      root: r.root,
      indexHash: r.indexHash,
    },
    prefix: r.prefix,
    fileCount: r.fileCount,
  };
}

/** What a seal needs to remember between choosing its secrets and finishing the manifest. Plain bytes, so it can be wiped. */
export interface SealState {
  room: RoomContext;
  signerRef: SignerRef;
  privacy: 0 | 1;
  prior?: SealDocumentV2Input["prior"];
  chunkSize?: number;
  epoch: bigint;
  dek: Uint8Array;
  rk: Uint8Array;
  bodySalt: Uint8Array;
  docNonce: Uint8Array;
  contentId: Uint8Array;
  signerHash: Uint8Array;
  bodyCtx: Uint8Array;
  /** False once wiped or finished: a state is used for one document, once. */
  alive: boolean;
}

function newSealState(i: {
  ctx: RoomContext;
  signerRef: SignerRef;
  privacy: 0 | 1;
  prior?: SealDocumentV2Input["prior"];
  chunkSize?: number;
}): SealState {
  const sHash = signerHash(i.signerRef);
  const docNonce = i.prior?.docNonce ?? rnd(16);
  const contentId = rnd(16);
  return {
    room: i.ctx,
    signerRef: i.signerRef,
    privacy: i.privacy,
    ...(i.prior ? { prior: i.prior } : {}),
    ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
    epoch: i.prior?.epoch ?? 0n,
    dek: rnd(32),
    rk: rnd(32),
    bodySalt: rnd(16),
    docNonce,
    contentId,
    signerHash: sHash,
    bodyCtx: makeBodyCtx({ ...i.ctx, docNonce, contentId, bodyAuthor: sHash }),
    alive: true,
  };
}

/** Zeroes every secret in a seal state and marks it unusable. */
export function wipeSealState(st: SealState): void {
  wipe(st.dek, st.rk, st.bodySalt, st.docNonce, st.contentId);
  st.alive = false;
}

interface AssembleInput {
  body: { chunkCount: number; sizePadded: number; root: Uint8Array; indexHash: Uint8Array };
  fileCount: number;
  fileIndex?: { sizePadded: number; root: Uint8Array } | undefined;
  thumbs: Array<{ index: number; sizePadded: number; root: Uint8Array }>;
  recipients: Recipient[];
  links?: LinkSpec[] | undefined;
  bodyUris: string[];
  rosterUris?: string[] | undefined;
  sidecarUris?: string[] | undefined;
  trailer?: TrailerItem[] | undefined;
}

/** Everything after the body and its sidecars exist: members, links, roster, manifest, signature, envelope. */
async function assemble(
  st: SealState,
  a: AssembleInput,
  signMessage: (message: Uint8Array) => Uint8Array,
): Promise<SealedDocumentV2 & { rosterBlobOut?: SealedDocumentV2["rosterBlob"] }> {
  if (!st.alive) throw new V2Error("INTERNAL_ERROR", "this seal was already finished or wiped");
  if (a.recipients.length > 1024)
    throw new V2Error("TOO_LARGE", "too many recipients for one document");
  const { dek, rk, docNonce, epoch, bodyCtx: ctx, signerHash: sHash } = st;
  const sched = bodySchedule(dek, ctx, st.bodySalt);
  const bodyCommit = sched.bodyCommit.slice();
  wipe(sched.encKey, sched.noncePrefix, sched.bodyCommit);

  const thumbIn = [...a.thumbs].sort((x, y) => x.index - y.index);
  for (let k = 0; k < thumbIn.length; k++) {
    const t = thumbIn[k] as { index: number };
    if (!Number.isInteger(t.index) || t.index < 0 || t.index >= a.fileCount)
      throw new V2Error("MALFORMED", "a preview is for a file that is not in the bundle");
    if (k > 0 && (thumbIn[k - 1] as { index: number }).index === t.index)
      throw new V2Error("MALFORMED", "a file has one preview at most");
  }
  if (thumbIn.length + (a.fileIndex ? 1 : 0) > 64)
    throw new V2Error("TOO_LARGE", "too many sidecars: at most 63 previews with a file index");

  // leaves: members, link commitments, dummies
  const recs = a.recipients.map((r) => {
    const salt = rnd(16);
    const keyHash = memberKeyHash(
      r.recipient.mlkemPublicKey,
      r.recipient.x25519PublicKey ?? new Uint8Array(32),
    );
    const leaf = leafHash(
      1,
      memberCommit(salt, r.address, keyHash, r.cardHash),
      r.expiresAt,
      account20Of(r.address),
    );
    return {
      r,
      salt,
      keyHash,
      leaf,
      roomTagKey: r.roomTagKey ?? rnd(32),
      known: r.roomTagKey !== undefined,
    };
  });
  const links = (a.links ?? []).map((l) => {
    const linkId = rnd(16);
    const fetchToken = linkFetchToken(l.secret, linkId);
    return {
      l,
      linkId,
      fetchToken,
      leaf: leafHash(2, linkCommit(linkId, fetchToken), l.expiresAt),
    };
  });
  const bucket = st.privacy === 1 ? bucketFor(recs.length) : recs.length;
  const dummyMembers = Array.from({ length: bucket - recs.length }, () => ({
    entry: dummyEntry(st.room.chainId),
    leaf: leafHash(3, dummyCommit(rnd(32)), 0n),
  }));
  const real = [
    ...recs.map((r) => r.leaf),
    ...dummyMembers.map((d) => d.leaf),
    ...links.map((l) => l.leaf),
  ];
  const extra = Array.from({ length: 4096 }, () => leafHash(3, dummyCommit(rnd(32)), 0n)).slice(
    0,
    Math.max(0, nextPow2(real.length) - real.length),
  );
  const leaves = padLeaves(real, extra);
  const memberRoot = memberRootCommitment(leaves);

  const prevManifestHash = st.prior?.prevManifestHash ?? ZERO32.slice();
  const dctx = makeDocCtx({
    ...st.room,
    docNonce,
    epoch,
    signerHash: sHash,
    memberRoot,
    bodyCommit,
    privacyMode: st.privacy,
    prevManifestHash,
  });

  // entries
  const members: Array<MemberRecord & { sortKey: Uint8Array }> = [];
  for (const r of recs) {
    const plaintext: EntryPlaintext = {
      dek,
      rk,
      salt: r.salt,
      roomTagKey: r.roomTagKey,
      expiresAt: r.r.expiresAt,
      cardHash: r.r.cardHash,
    };
    const entry = sealEntry({
      chainId: st.room.chainId,
      docCtx: dctx,
      address: r.r.address,
      recipient: r.r.recipient,
      plaintext,
    });
    const tag = r.known ? entryTag(r.roomTagKey, docNonce, epoch) : randomTag();
    members.push({
      tag,
      entry,
      sortKey: st.privacy === 1 ? r.leaf : new TextEncoder().encode(r.r.address),
      ...(st.privacy === 0
        ? {
            open: {
              address: r.r.address,
              keyHash: r.keyHash,
              salt: r.salt,
              cardHash: r.r.cardHash,
              expiresAt: r.r.expiresAt,
            },
          }
        : {}),
    });
  }
  for (const d of dummyMembers) members.push({ tag: randomTag(), entry: d.entry, sortKey: d.leaf });
  members.sort((x, y) => cmpBytes(x.sortKey, y.sortKey));

  // links
  const linkRecords: LinkRecord[] = [];
  for (const l of links) {
    const w = await wrapLink(l.l.secret, dctx, l.linkId, dek);
    linkRecords.push({
      linkId: l.linkId,
      mode: l.l.mode,
      expiresAt: l.l.expiresAt,
      ...(l.l.argon2 ? { argon2: l.l.argon2 } : {}),
      wrap: w.wrap,
    });
  }
  linkRecords.sort((x, y) => compareLeaves(pad32(x.linkId), pad32(y.linkId)));

  // roster
  let roster: ManifestV2["roster"] = { kind: 0, sizePadded: 0n, root: ZERO32.slice(), uris: [] };
  let rosterRootValue: Uint8Array = ZERO32.slice();
  let rosterKeyCommitValue: Uint8Array = ZERO32.slice();
  let rosterBlob: SealedDocumentV2["rosterBlob"];
  if (recs.length > 0) {
    const records: RosterRecord[] = recs
      .map((r) => ({
        leafHash: r.leaf,
        salt: r.salt,
        expiresAt: r.r.expiresAt,
        cardBytes: r.r.cardBytes,
      }))
      .sort((x, y) => compareLeaves(x.leafHash, y.leafHash));
    rosterRootValue = rosterRoot(records);
    if (st.privacy === 1) {
      const sealed = await sealRoster(records, rk, ctx, st.chunkSize);
      rosterBlob = { chunks: sealed.chunks };
      roster = {
        kind: 2,
        sizePadded: BigInt(sealed.chunks.reduce((n, c) => n + c.length, 0)),
        root: sealed.root,
        uris: a.rosterUris ?? [],
      };
      rosterKeyCommitValue = rkCommit(rk, ctx);
    } else {
      const plain = encodeRoster(records);
      rosterBlob = { plain };
      roster = {
        kind: 1,
        sizePadded: BigInt(plain.length),
        root: rosterRootValue,
        uris: a.rosterUris ?? [],
      };
    }
  }

  const manifest: ManifestV2 = {
    ...st.room,
    evmChainId: BigInt(st.room.evmChainId),
    docIdField: st.prior ? st.prior.docId : ZERO32.slice(),
    // copies: the seal state is wiped when this returns, and the manifest handed back must not be wiped with it
    docNonce: docNonce.slice(),
    epoch,
    prevManifestHash,
    privacyMode: st.privacy,
    signer: st.signerRef,
    memberRoot,
    bucket,
    leaves,
    members: members.map(({ sortKey: _k, ...m }) => m),
    links: linkRecords,
    body: {
      contentId: st.contentId.slice(),
      bodyAuthor: sHash,
      salt: st.bodySalt.slice(),
      chunkSize: st.chunkSize ?? CHUNK_SIZE,
      chunkCount: a.body.chunkCount,
      sizePadded: BigInt(a.body.sizePadded),
      root: a.body.root,
      indexHash: a.body.indexHash,
      uris: a.bodyUris,
    },
    sidecars: [
      ...thumbIn.map((t) => ({
        kind: 2,
        index: t.index,
        sizePadded: BigInt(t.sizePadded),
        root: t.root,
        uris: [] as string[],
      })),
      ...(a.fileIndex
        ? [
            {
              kind: 3,
              index: 0,
              sizePadded: BigInt(a.fileIndex.sizePadded),
              root: a.fileIndex.root,
              uris: a.sidecarUris ?? [],
            },
          ]
        : []),
    ],
    roster,
    rosterRoot: rosterRootValue,
    rosterKeyCommit: rosterKeyCommitValue,
    bodyCommit,
  };
  const manifestBytes = encodeManifest(manifest);
  const signature = signMessage(signedBytes(manifestBytes));
  const envelopeBytes = encodeEnvelopeV2({ manifestBytes, signature, trailer: a.trailer ?? [] });
  const manifestHash = manifestHashOfBytes(manifestBytes);
  const docId = st.prior ? st.prior.docId : docIdEpoch0(st.room.roomId, manifestHash);

  const roomTagKeys = new Map(recs.map((r) => [r.r.address, r.roomTagKey]));
  return {
    envelopeBytes,
    manifest,
    manifestBytes,
    manifestHash,
    docId,
    bodyChunks: [],
    ...(rosterBlob ? { rosterBlob } : {}),
    secrets: { dek, rk, roomTagKeys, linkFetchTokens: links.map((l) => l.fetchToken) },
  };
}

async function sealCore(
  i: Omit<SealDocumentV2Input, "bundle">,
  makeBody: BodyMaker,
): Promise<SealedDocumentV2> {
  // refuse an oversized request before validating each item
  if (i.recipients.length > 1024)
    throw new V2Error("TOO_LARGE", "too many recipients for one document");
  const st = newSealState({
    ctx: i.ctx,
    signerRef: i.signer.ref,
    privacy: i.privacy,
    ...(i.prior ? { prior: i.prior } : {}),
    ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
  });
  const body = await makeBody(st.dek, st.bodyCtx, st.bodySalt);
  const thumbIn = [...(i.thumbnails ?? [])].sort((x, y) => x.index - y.index);
  const thumbSealed = [];
  for (const t of thumbIn) {
    if (!Number.isInteger(t.index) || t.index < 0 || t.index >= body.fileCount)
      throw new V2Error("MALFORMED", "a preview is for a file that is not in the bundle");
    thumbSealed.push({
      index: t.index,
      sealed: await sealThumb({ dek: st.dek, bodyCtx: st.bodyCtx, index: t.index, thumb: t.thumb }),
    });
  }
  const fileIndex = i.fileIndex
    ? await sealFileIndex({
        dek: st.dek,
        bodyCtx: st.bodyCtx,
        prefix: body.prefix,
        ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
      })
    : undefined;
  const out = await assemble(
    st,
    {
      body,
      fileCount: body.fileCount,
      ...(fileIndex ? { fileIndex } : {}),
      thumbs: thumbSealed.map((t) => ({
        index: t.index,
        sizePadded: t.sealed.sizePadded,
        root: t.sealed.root,
      })),
      recipients: i.recipients,
      links: i.links,
      bodyUris: i.bodyUris,
      rosterUris: i.rosterUris,
      sidecarUris: i.sidecarUris,
      trailer: i.trailer,
    },
    (message) => mldsa87.sign(i.signer.secretKey, message, { hedged: true }),
  );
  return {
    ...out,
    bodyChunks: body.chunks,
    ...(fileIndex ? { fileIndexBlob: { chunks: fileIndex.chunks } } : {}),
    ...(thumbSealed.length
      ? { thumbBlobs: thumbSealed.map((t) => ({ index: t.index, chunks: t.sealed.chunks })) }
      : {}),
  };
}

const nextPow2 = (n: number) => {
  let p = 1;
  while (p < n) p *= 2;
  return p;
};
const pad32 = (b: Uint8Array) => {
  const o = new Uint8Array(32);
  o.set(b);
  return o;
};
const cmpBytes = (a: Uint8Array, b: Uint8Array) => {
  const n = Math.min(a.length, b.length);
  for (let k = 0; k < n; k++) if (a[k] !== b[k]) return (a[k] as number) - (b[k] as number);
  return a.length - b.length;
};

export interface ExpectedContext extends Omit<RoomContext, "evmChainId"> {
  evmChainId: number;
}

export interface OpenCommon {
  envelopeBytes: Uint8Array;
  expected: ExpectedContext;
  /** The signer's public key for a signer reference, or null when it cannot be resolved (then opening stops). */
  signerKey: (ref: SignerRef) => Uint8Array | null;
  bodyChunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  rosterChunks?: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  /** The file index sidecar's chunks, when the caller has them: after the body opens, the two must agree (§6.1). */
  fileIndexChunks?: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  chunkSize?: number;
}

export interface OpenedDocument {
  manifest: ManifestV2;
  header: ReturnType<typeof decodeBundle>["header"];
  files: ReturnType<typeof decodeBundle>["files"];
  roster?: RosterRecord[];
}

function checkEnvelope(
  c: Pick<OpenCommon, "envelopeBytes" | "expected" | "signerKey"> & { trustSignature?: boolean },
): {
  manifest: ManifestV2;
  manifestBytes: Uint8Array;
  env: ReturnType<typeof decodeEnvelopeV2>;
} {
  const env = decodeEnvelopeV2(c.envelopeBytes);
  const m = decodeManifest(env.manifestBytes);
  const e = c.expected;
  if (
    m.chainId !== e.chainId ||
    m.evmChainId !== BigInt(e.evmChainId) ||
    !equalCt(m.contract, e.contract) ||
    !equalCt(m.roomId, e.roomId) ||
    m.appId !== e.appId ||
    m.purpose !== e.purpose
  ) {
    throw new V2Error(
      "CONTEXT_MISMATCH",
      "the document is for another chain, contract, room or application",
    );
  }
  // a caller that has just run `verifyV2` (which judges the signature, rotated keys and devices included) says so
  if (!c.trustSignature) {
    const key = c.signerKey(m.signer);
    if (!key || !verifyManifestSignature(key, env.manifestBytes, env.signature))
      throw new V2Error("SIGNATURE_INVALID", "the signature does not verify");
  }
  return { manifest: m, manifestBytes: env.manifestBytes, env };
}

const bodyCtxOf = (m: ManifestV2): Uint8Array =>
  makeBodyCtx({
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

async function openWithDek(
  c: OpenCommon,
  m: ManifestV2,
  dek: Uint8Array,
  rk?: Uint8Array,
): Promise<OpenedDocument> {
  const ctx = makeBodyCtx({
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
  const chunks = await openBody({
    dek,
    bodyCtx: ctx,
    salt16: m.body.salt,
    bodyCommit: m.bodyCommit,
    chunks: c.bodyChunks,
    chunkCount: m.body.chunkCount,
    expectedRoot: m.body.root,
    ...(c.chunkSize !== undefined ? { chunkSize: c.chunkSize } : {}),
  });
  const plain = concat(...chunks);
  const bundle = decodeBundle(plain);
  const indexRef = m.sidecars.find((x) => x.kind === 3);
  if (indexRef && c.fileIndexChunks) {
    const idx = await openFileIndex({
      dek,
      bodyCtx: ctx,
      chunks: c.fileIndexChunks,
      chunkCount: Math.ceil(Number(indexRef.sizePadded) / ((c.chunkSize ?? CHUNK_SIZE) + 16)),
      root: indexRef.root,
      ...(c.chunkSize !== undefined ? { chunkSize: c.chunkSize } : {}),
    });
    checkAgainstBody(idx.prefix, plain);
  }
  let roster: RosterRecord[] | undefined;
  if (rk && m.roster.kind === 2 && c.rosterChunks) {
    roster = await openRoster({
      chunks: c.rosterChunks,
      rk,
      bodyCtx: ctx,
      chunkCount: Math.ceil(Number(m.roster.sizePadded) / ((c.chunkSize ?? CHUNK_SIZE) + 16)),
      chunkRoot: m.roster.root,
      expectedRosterRoot: m.rosterRoot,
      ...(c.chunkSize !== undefined ? { chunkSize: c.chunkSize } : {}),
    });
  }
  return { manifest: m, header: bundle.header, files: bundle.files, ...(roster ? { roster } : {}) };
}

export interface MemberSearch {
  address: string;
  /** Active generation first. */
  generations: readonly SealKeyPair[];
  roomTagKey?: Uint8Array;
}
export interface OpenAsMember extends OpenCommon, MemberSearch {}

/**
 * Finds this member's entry and hands the DEK and roster key to `f`: entry search, then the BINDING check (my leaf, recomputed from my own data, is in the signed root).
 * It does NOT judge whether the membership is still valid today (`expiresAt` is evaluated at the document's `anchoredAt`
 * by the public verifier): "opened" is never "still allowed".
 */
async function withMemberDek<T>(
  o: MemberSearch &
    Pick<OpenCommon, "envelopeBytes" | "expected" | "signerKey"> & { trustSignature?: boolean },
  f: (
    m: ManifestV2,
    dek: Uint8Array,
    rk: Uint8Array,
    ctx: Uint8Array,
    /** The leaf of the entry that was opened, already checked to be in the signed member root. */
    myLeaf: Uint8Array,
  ) => Promise<T>,
): Promise<T> {
  const { manifest: m } = checkEnvelope(o);
  for (const e of m.members) validateEntry(e.entry);
  const mroot = m.memberRoot;
  const dctx = makeDocCtx({
    chainId: m.chainId,
    evmChainId: Number(m.evmChainId),
    contract: m.contract,
    roomId: m.roomId,
    docNonce: m.docNonce,
    epoch: m.epoch,
    signerHash: signerHash(m.signer),
    memberRoot: mroot,
    bodyCommit: m.bodyCommit,
    privacyMode: m.privacyMode,
    prevManifestHash: m.prevManifestHash,
  });
  const found = findMyEntry({
    chainId: m.chainId,
    docCtx: dctx,
    address: o.address,
    generations: o.generations,
    entries: m.members.map((x) => x.entry),
    tags: m.members.map((x) => x.tag),
    ...(o.roomTagKey ? { myTag: entryTag(o.roomTagKey, m.docNonce, m.epoch) } : {}),
  });
  if (!found)
    throw new V2Error("MEMBER_BINDING_FAILED", "no entry of this document is for this member");
  const p = found.plaintext;
  const gen = o.generations[found.generation] as SealKeyPair;
  const keyHash = memberKeyHash(gen.mlkemPublicKey, gen.x25519PublicKey);
  const myLeaf = leafHash(
    1,
    memberCommit(p.salt, o.address, keyHash, p.cardHash),
    p.expiresAt,
    account20Of(o.address),
  );
  if (!m.leaves.some((l) => equalCt(l, myLeaf)))
    throw new V2Error(
      "LEAF_NOT_IN_ROOT",
      "the member's own commitment is not in the signed member root",
    );
  if (
    m.privacyMode === 1 &&
    m.roster.kind === 2 &&
    !equalCt(
      rkCommit(
        p.rk,
        makeBodyCtx({
          chainId: m.chainId,
          evmChainId: Number(m.evmChainId),
          contract: m.contract,
          roomId: m.roomId,
          docNonce: m.docNonce,
          contentId: m.body.contentId,
          bodyAuthor: m.body.bodyAuthor,
          appId: m.appId,
          purpose: m.purpose,
        }),
      ),
      m.rosterKeyCommit,
    )
  ) {
    throw new V2Error("MEMBER_BINDING_FAILED", "the roster key does not match its commitment");
  }
  try {
    return await f(m, p.dek, p.rk, bodyCtxOf(m), myLeaf.slice());
  } finally {
    wipe(p.dek, p.rk, p.roomTagKey);
  }
}

/** Opens as a member (see `withMemberDek`) and decrypts the body. */
export const openDocumentAsMember = (o: OpenAsMember): Promise<OpenedDocument> =>
  withMemberDek(o, (m, dek, rk) => openWithDek(o, m, dek, rk));

export interface OpenViaLink extends OpenCommon, LinkSearch {}

export interface LinkSearch {
  /** Derives the link secret for one link record, or null when this holder cannot (wrong mode, missing key or password). */
  deriveSecret: (rec: LinkRecord) => Uint8Array | null;
  /**
   * The public id of the link the holder was given (`#l=<linkId>` in the URL). When present, ONLY that record is tried: a
   * hostile manifest cannot make the page grind through every password record.
   */
  linkId?: Uint8Array;
  /** Without a link id: how many password records (each one an Argon2 run) are tried at most. */
  maxPasswordAttempts?: number;
  /** Without a link id: the total Argon2 memory, in KiB, the tried records may add up to. */
  argonBudgetKiB?: number;
}

/** Finds the link record that opens (the one named by `linkId`, or a bounded search) and hands its DEK to `f`. */
async function withLinkDek<T>(
  o: LinkSearch & Pick<OpenCommon, "envelopeBytes" | "expected" | "signerKey">,
  f: (m: ManifestV2, dek: Uint8Array, ctx: Uint8Array) => Promise<T>,
): Promise<T> {
  const { manifest: m } = checkEnvelope(o);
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
  const candidates = o.linkId
    ? m.links.filter((r) => equalCt(r.linkId, o.linkId as Uint8Array))
    : m.links;
  let passwordTries = 0;
  let memory = 0;
  const maxTries = o.maxPasswordAttempts ?? 4;
  const budget = o.argonBudgetKiB ?? 128 * 1024;
  for (const rec of candidates) {
    if (rec.argon2 && !o.linkId) {
      // each password record costs an Argon2 run: cap the count and the summed memory before spending any of it
      if (passwordTries >= maxTries || memory + rec.argon2.mKiB > budget) continue;
      passwordTries++;
      memory += rec.argon2.mKiB;
    }
    const s = o.deriveSecret(rec);
    if (!s) continue;
    let dek: Uint8Array;
    try {
      dek = await unwrapLink(s, dctx, rec.linkId, rec.wrap);
    } catch {
      continue;
    } finally {
      wipe(s);
    }
    try {
      return await f(m, dek, bodyCtxOf(m)); // a link holder never gets RK: no roster
    } finally {
      wipe(dek);
    }
  }
  throw new V2Error("BAD_PASSWORD", "no link of this document opens with this secret");
}

/** Opens as a link holder: the record named by `linkId`, or else a bounded search; the first wrap that opens gives the DEK. */
export const openDocumentViaLink = (o: OpenViaLink): Promise<OpenedDocument> =>
  withLinkDek(o, (m, dek) => openWithDek(o, m, dek));

// ---- the file index, without the body (SPEC-ENVELOPE-V2 §6.1) ---------------------------------------------------------------
export interface OpenIndexCommon {
  envelopeBytes: Uint8Array;
  expected: ExpectedContext;
  signerKey: (ref: SignerRef) => Uint8Array | null;
  fileIndexChunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  /**
   * The first ciphertext chunks of the body (0..k, enough to cover the header), when the caller has them: the index is then
   * compared with the body's own start, which makes it "checked against the file".
   */
  leadingBodyChunks?: readonly Uint8Array[];
  chunkSize?: number;
}
export interface FileList {
  header: ReturnType<typeof decodeBundle>["header"];
  /** Length of `u32 headerLen ‖ header`: files start this far into the body plaintext. */
  prefixLength: number;
  /** True when the leading body chunks were decrypted and the index matched them. Still not "verified": the root is unchecked. */
  checkedAgainstFile: boolean;
  manifest: ManifestV2;
}

async function listFiles(
  c: OpenIndexCommon,
  m: ManifestV2,
  dek: Uint8Array,
  ctx: Uint8Array,
): Promise<FileList> {
  const ref = m.sidecars.find((x) => x.kind === 3);
  if (!ref) throw new V2Error("MALFORMED", "this document has no file index");
  const idx = await openFileIndex({
    dek,
    bodyCtx: ctx,
    chunks: c.fileIndexChunks,
    chunkCount: Math.ceil(Number(ref.sizePadded) / ((c.chunkSize ?? CHUNK_SIZE) + 16)),
    root: ref.root,
    ...(c.chunkSize !== undefined ? { chunkSize: c.chunkSize } : {}),
  });
  const total = idx.header.files.reduce((n, f) => n + f.size, 0n);
  if (total > m.body.sizePadded)
    throw new V2Error("MALFORMED", "the file list is longer than the file");
  let checkedAgainstFile = false;
  if (c.leadingBodyChunks) {
    const start = await openLeadingChunks({
      dek,
      bodyCtx: ctx,
      salt16: m.body.salt,
      bodyCommit: m.bodyCommit,
      chunkCount: m.body.chunkCount,
      chunks: c.leadingBodyChunks,
      ...(c.chunkSize !== undefined ? { chunkSize: c.chunkSize } : {}),
    });
    checkAgainstBody(idx.prefix, start);
    checkedAgainstFile = true;
  }
  return { header: idx.header, prefixLength: idx.prefix.length, checkedAgainstFile, manifest: m };
}

export const openFileIndexViaLink = (o: OpenIndexCommon & LinkSearch): Promise<FileList> =>
  withLinkDek(o, (m, dek, ctx) => listFiles(o, m, dek, ctx));
export const openFileIndexAsMember = (o: OpenIndexCommon & MemberSearch): Promise<FileList> =>
  withMemberDek(o, (m, dek, _rk, ctx) => listFiles(o, m, dek, ctx));

// ---- opening a body that is written out as it is decrypted (SPEC-ENVELOPE-V2 §5.3) ---------------------------------------------
/** Where a streamed open puts what it decrypts. Everything a sink has seen is PROVISIONAL until the open resolves. */
export interface BodySink {
  /** The bundle header, as soon as its bytes are in. */
  onHeader(header: ReturnType<typeof decodeBundle>["header"]): void | Promise<void>;
  /** The bytes of file `index`, in order and in pieces, never past the file's end. */
  onData(index: number, piece: Uint8Array): void | Promise<void>;
}

const MAX_HEADER = 4 << 20;

/**
 * Feeds decrypted plaintext through the bundle rules without holding it: the header first, then each file's bytes to the sink
 * while its SHA3-256 runs, then the zero padding. Throws on the first violation; the caller discards what the sink received.
 */
export function bundleSplitter(sink: BodySink) {
  let head = new Uint8Array(0);
  let header: ReturnType<typeof decodeBundle>["header"] | undefined;
  let prefixLength = 0;
  let index = 0;
  let left = 0;
  let hasher = sha3_256.create();
  let total = 0;
  let consumed = 0; // file bytes passed on
  let padding = 0;

  const startFile = () => {
    const f = (header as NonNullable<typeof header>).files[index];
    left = f ? Number(f.size) : 0;
    hasher = sha3_256.create();
  };
  const finishFile = () => {
    const f = (header as NonNullable<typeof header>).files[index] as { sha3: Uint8Array };
    if (!equalCt(hasher.digest(), f.sha3))
      throw new V2Error("CHUNK_AUTH_FAILED", "a file does not match its recorded hash");
    index++;
    startFile();
  };
  const data = async (bytes: Uint8Array) => {
    const h = header as NonNullable<typeof header>;
    let at = 0;
    for (;;) {
      while (index < h.files.length && left === 0) finishFile();
      if (at >= bytes.length) break;
      if (index >= h.files.length) {
        if (!bytes.subarray(at).every((b) => b === 0))
          throw new V2Error("PADDING_NOT_ZERO", "the padding is not all zero");
        padding += bytes.length - at;
        break;
      }
      const take = Math.min(bytes.length - at, left);
      const piece = bytes.subarray(at, at + take);
      hasher.update(piece);
      await sink.onData(index, piece);
      left -= take;
      consumed += take;
      at += take;
    }
  };
  return {
    async push(pt: Uint8Array) {
      total += pt.length;
      if (header) return data(pt);
      const merged = new Uint8Array(head.length + pt.length);
      merged.set(head);
      merged.set(pt, head.length);
      head = merged;
      if (head.length < 4) return;
      const hl = new DataView(head.buffer, head.byteOffset).getUint32(0);
      if (hl > MAX_HEADER) throw new V2Error("MALFORMED", "the bundle header is too long");
      if (head.length < 4 + hl) return;
      const parsed = decodeBundlePrefix(head);
      header = parsed.header;
      prefixLength = parsed.prefixLength;
      await sink.onHeader(header);
      startFile();
      const rest = head.subarray(prefixLength);
      head = new Uint8Array(0);
      await data(rest);
    },
    finish() {
      if (!header) throw new V2Error("MALFORMED", "the body ended before its header");
      while (index < header.files.length && left === 0) finishFile();
      if (index < header.files.length)
        throw new V2Error("MALFORMED", "the body ended inside a file");
      const used = prefixLength + consumed;
      if (padme(used) !== total)
        throw new V2Error("MALFORMED", "the bundle is not padded to its size class");
      void padding;
      return header;
    },
  };
}

async function openWithDekStreaming(
  c: OpenCommon,
  m: ManifestV2,
  dek: Uint8Array,
  sink: BodySink,
): Promise<{ manifest: ManifestV2; header: ReturnType<typeof decodeBundle>["header"] }> {
  const split = bundleSplitter(sink);
  await openBody({
    dek,
    bodyCtx: bodyCtxOf(m),
    salt16: m.body.salt,
    bodyCommit: m.bodyCommit,
    chunks: c.bodyChunks,
    chunkCount: m.body.chunkCount,
    expectedRoot: m.body.root,
    onChunk: (pt) => split.push(pt),
    ...(c.chunkSize !== undefined ? { chunkSize: c.chunkSize } : {}),
  });
  return { manifest: m, header: split.finish() };
}

/**
 * Opens as a link holder without holding the plaintext: decrypted bytes go to `sink` as they verify chunk by chunk, and the
 * promise resolves only after the last chunk, the Merkle root, every file's hash and the padding have verified. If it
 * rejects, everything the sink received must be deleted.
 */
export const openDocumentViaLinkStreaming = (
  o: OpenViaLink & { sink: BodySink },
): Promise<{ manifest: ManifestV2; header: ReturnType<typeof decodeBundle>["header"] }> =>
  withLinkDek(o, (m, dek) => openWithDekStreaming(o, m, dek, o.sink));
export const openDocumentAsMemberStreaming = (
  o: OpenAsMember & { sink: BodySink },
): Promise<{ manifest: ManifestV2; header: ReturnType<typeof decodeBundle>["header"] }> =>
  withMemberDek(o, (m, dek) => openWithDekStreaming(o, m, dek, o.sink));

// ---- one file of a body, without the others (SPEC-ENVELOPE-V2 §6.1) ------------------------------------------------------------
/** Which chunks cover file `fileIndex`, and the ciphertext byte range to fetch for them. */
export function chunksOfFile(
  header: ReturnType<typeof decodeBundle>["header"],
  prefixLength: number,
  fileIndex: number,
  o: { chunkSize?: number; chunkCount: number; sizePadded: number },
): {
  start: number;
  end: number;
  firstChunk: number;
  lastChunk: number;
  wireStart: number;
  wireEnd: number;
} {
  const f = header.files[fileIndex];
  if (!f) throw new RangeError("no such file");
  const size = o.chunkSize ?? CHUNK_SIZE;
  const start = prefixLength + Number(f.offset);
  const end = start + Number(f.size);
  const firstChunk = Math.floor(start / size);
  const lastChunk = f.size === 0n ? firstChunk : Math.floor((end - 1) / size);
  const wire = size + 16;
  return {
    start,
    end,
    firstChunk,
    lastChunk,
    wireStart: firstChunk * wire,
    wireEnd: f.size === 0n ? firstChunk * wire : Math.min(o.sizePadded, (lastChunk + 1) * wire),
  };
}

/**
 * Opens ONE file of the body as a link holder: only the chunks that cover it are decrypted, each authenticated under the
 * committed key with its position, and the file's SHA3-256 (from the signed, index-checked header) is verified before this
 * resolves. It says nothing about the other files or the Merkle root: the caller shows "this file checked", never "verified".
 * `header` and `prefixLength` come from `openFileIndexViaLink` (which checked them against the body's first chunks).
 */
export function openFileViaLink(
  o: Omit<OpenIndexCommon, "fileIndexChunks"> &
    LinkSearch & {
      /** From `openFileIndexViaLink` with the leading body chunks: the list must have been checked against the file. */
      list: Pick<FileList, "header" | "prefixLength" | "checkedAgainstFile">;
      fileIndex: number;
      /** Ciphertext chunks starting at `chunksOfFile(...).firstChunk`. */
      chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
      onData: (piece: Uint8Array) => void | Promise<void>;
    },
): Promise<void> {
  return withLinkDek(o, async (m, dek, ctx) => {
    if (!o.list.checkedAgainstFile)
      throw new V2Error("MALFORMED", "the file list was not checked against the file");
    const f = o.list.header.files[o.fileIndex];
    if (!f) throw new V2Error("MALFORMED", "no such file");
    const r = chunksOfFile(o.list.header, o.list.prefixLength, o.fileIndex, {
      ...(o.chunkSize !== undefined ? { chunkSize: o.chunkSize } : {}),
      chunkCount: m.body.chunkCount,
      sizePadded: Number(m.body.sizePadded),
    });
    const h = sha3_256.create();
    let delivered = 0n;
    await openByteRange({
      dek,
      bodyCtx: ctx,
      salt16: m.body.salt,
      bodyCommit: m.bodyCommit,
      chunkCount: m.body.chunkCount,
      start: r.start,
      end: r.end,
      chunks: o.chunks,
      onData: async (p) => {
        h.update(p);
        delivered += BigInt(p.length);
        await o.onData(p);
      },
      ...(o.chunkSize !== undefined ? { chunkSize: o.chunkSize } : {}),
    });
    if (delivered !== f.size)
      throw new V2Error("MALFORMED", "the file is not the size its list says");
    if (!equalCt(h.digest(), f.sha3))
      throw new V2Error("CHUNK_AUTH_FAILED", "the file does not match its recorded hash");
  });
}

// ---- previews (SPEC-ENVELOPE-V2 §6.2) ----------------------------------------------------------------------------------------
export interface OpenedThumbs {
  thumbs: Map<number, Thumb>;
  /** File indexes whose preview was dropped: wrong tags, root, size, padding or format. The document is unaffected. */
  dropped: number[];
}

/**
 * Opens the previews a link holder can see. A preview for a file that is not in the list is ignored; one that fails any check
 * is dropped and that file simply has none. Nothing here can fail the document.
 */
export function openThumbnailsViaLink(
  o: Pick<OpenIndexCommon, "envelopeBytes" | "expected" | "signerKey"> &
    LinkSearch & {
      fileCount: number;
      /** The ciphertext chunks of the preview sidecar for a file index, or null when they are not there. */
      chunksFor: (index: number) => Promise<Uint8Array[] | null>;
    },
): Promise<OpenedThumbs> {
  return withLinkDek(o, async (m, dek, ctx) => {
    const thumbs = new Map<number, Thumb>();
    const dropped: number[] = [];
    for (const ref of m.sidecars) {
      if (ref.kind !== 2 || ref.index >= o.fileCount) continue;
      try {
        const chunks = await o.chunksFor(ref.index);
        if (!chunks) throw new V2Error("MALFORMED", "no preview data");
        thumbs.set(
          ref.index,
          await openThumb({ dek, bodyCtx: ctx, index: ref.index, chunks, root: ref.root }),
        );
      } catch {
        dropped.push(ref.index);
      }
    }
    return { thumbs, dropped };
  });
}

// ---- the page holds keys, not the DEK (SPEC-BRIDGE §6.5) ------------------------------------------------------------------------
/**
 * What the local signer hands a page in place of the DEK: the key schedules for exactly one document. Each is `{ encKey,
 * noncePrefix }` for one stream. The DEK and the roster key stay in the signer.
 */
export interface PageKeys {
  body: KeySchedule;
  fileIndex?: KeySchedule;
  /** By the file's index in the bundle, for each preview the manifest lists. */
  thumbs: Record<number, KeySchedule>;
  roster?: KeySchedule;
  /**
   * The member fetch token (32 bytes), derived from the DEK before it is wiped: the signer hands it to the page, which presents
   * it to the gateway to mint a download (the gateway holds its SHA-256, registered at upload).
   */
  memberFetchToken?: Uint8Array;
}

export function wipePageKeys(k: PageKeys): void {
  const all = [k.body, k.fileIndex, k.roster, ...Object.values(k.thumbs)];
  for (const s of all) if (s) wipe(s.encKey, s.noncePrefix);
  if (k.memberFetchToken) wipe(k.memberFetchToken);
}

export interface UnwrapInput extends VerifyInputV2 {
  address: string;
  /** Active generation first. */
  generations: readonly SealKeyPair[];
  roomTagKey?: Uint8Array;
}

export interface UnwrappedForPage {
  report: VerifyReportV2;
  manifest: ManifestV2;
  keys: PageKeys;
  /** The body context the streams are bound to (public, derived from the manifest): AAD for every stream. */
  bodyCtx: Uint8Array;
  /**
   * The manifest's key commitment, which the SIGNER checked against the DEK. A page without the DEK cannot recompute it; it can
   * only see that it is the one the signed manifest carries. Showing it as more than a consistency check would overclaim.
   */
  bodyCommit: Uint8Array;
  /**
   * The member's own leaf (32 bytes) in the manifest's member tree: the leaf of the entry this account opened, whose binding
   * was verified (not computed from anything the caller supplied). Not a secret: it is in the signed tree. The gateway asks for
   * it with a member's token request, and only the signer, which unwraps the entry, can say which leaf is the member's.
   */
  memberLeaf: Uint8Array;
}

/**
 * Runs for a member inside the local signer. It (1) runs the public checks and refuses on any failure, (2) finds this
 * account's entry and checks the member binding, (3) checks the key commitment against the DEK it opened, (4) derives the key
 * schedules a page needs for this one document and wipes the DEK and the roster key. Nothing it returns can open any other
 * document, or be turned back into the DEK.
 */
export async function unwrapForPage(i: UnwrapInput): Promise<UnwrappedForPage> {
  const report = await verifyV2(i);
  const failed = report.checks.filter((c) => c.status === "fail").map((c) => c.id);
  if (failed.length > 0)
    throw new V2Error("VERIFY_FAILED", `the document did not pass: ${failed.join(", ")}`, {
      failed,
    });
  const env = decodeEnvelopeV2(i.envelopeBytes);
  const manifest = decodeManifest(env.manifestBytes);
  let memberLeaf: Uint8Array | undefined;
  const keys = await withMemberDek(
    {
      envelopeBytes: i.envelopeBytes,
      expected: { ...i.expected, contract: i.contract.address, roomId: manifest.roomId },
      signerKey: () => null,
      trustSignature: true,
      address: i.address,
      generations: i.generations,
      ...(i.roomTagKey ? { roomTagKey: i.roomTagKey } : {}),
    },
    async (m, dek, rk, ctx, myLeaf) => {
      memberLeaf = myLeaf;
      if (!checkBodyCommit(m.bodyCommit, dek, ctx, m.body.salt))
        throw new V2Error(
          "KEY_COMMITMENT_MISMATCH",
          "the key does not match the document's key commitment",
        );
      const body = bodySchedule(dek, ctx, m.body.salt);
      const out: PageKeys = {
        body: { encKey: body.encKey, noncePrefix: body.noncePrefix },
        thumbs: {},
      };
      wipe(body.bodyCommit);
      if (m.sidecars.some((s) => s.kind === 3)) out.fileIndex = fileIndexSchedule(dek, ctx);
      for (const s of m.sidecars)
        if (s.kind === 2) out.thumbs[s.index] = thumbnailSchedule(dek, ctx, s.index);
      if (m.roster.kind === 2) out.roster = rosterSchedule(rk, ctx);
      out.memberFetchToken = memberFetchToken(dek, m.body.contentId);
      return out;
    },
  );
  return {
    report,
    manifest,
    keys,
    bodyCtx: bodyCtxOf(manifest),
    bodyCommit: manifest.bodyCommit.slice(),
    memberLeaf: memberLeaf as Uint8Array,
  };
}

// ---- opening with keys, on the page ---------------------------------------------------------------------------------------------
/** Streams a body into a sink with a key schedule (the page's worker, with keys from the signer). */
export async function openBodyStreamingWithKeys(i: {
  keys: KeySchedule;
  bodyCtx: Uint8Array;
  manifest: Pick<ManifestV2, "body">;
  bodyChunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  sink: BodySink;
  chunkSize?: number;
}): Promise<{ header: ReturnType<typeof decodeBundle>["header"] }> {
  const split = bundleSplitter(i.sink);
  await openBodyWithKeys({
    keys: i.keys,
    bodyCtx: i.bodyCtx,
    chunks: i.bodyChunks,
    chunkCount: i.manifest.body.chunkCount,
    expectedRoot: i.manifest.body.root,
    onChunk: (pt) => split.push(pt),
    ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
  });
  return { header: split.finish() };
}

/** The file list from the index with a key schedule, optionally checked against the body's first chunks. */
export async function openFileListWithKeys(i: {
  manifest: ManifestV2;
  bodyCtx: Uint8Array;
  fileIndexKeys: KeySchedule;
  fileIndexChunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  bodyKeys?: KeySchedule;
  leadingBodyChunks?: readonly Uint8Array[];
  chunkSize?: number;
}): Promise<{
  header: ReturnType<typeof decodeBundle>["header"];
  prefixLength: number;
  checkedAgainstFile: boolean;
}> {
  const m = i.manifest;
  const ref = m.sidecars.find((x) => x.kind === 3);
  if (!ref) throw new V2Error("MALFORMED", "this document has no file index");
  const idx = await openFileIndexWithKeys({
    keys: i.fileIndexKeys,
    bodyCtx: i.bodyCtx,
    chunks: i.fileIndexChunks,
    chunkCount: Math.ceil(Number(ref.sizePadded) / ((i.chunkSize ?? CHUNK_SIZE) + 16)),
    root: ref.root,
    ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
  });
  const total = idx.header.files.reduce((n, f) => n + f.size, 0n);
  if (total > m.body.sizePadded)
    throw new V2Error("MALFORMED", "the file list is longer than the file");
  let checkedAgainstFile = false;
  if (i.leadingBodyChunks && i.bodyKeys) {
    const start = await openLeadingChunksWithKeys({
      keys: i.bodyKeys,
      bodyCtx: i.bodyCtx,
      chunkCount: m.body.chunkCount,
      chunks: i.leadingBodyChunks,
      ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
    });
    checkAgainstBody(idx.prefix, start);
    checkedAgainstFile = true;
  }
  return { header: idx.header, prefixLength: idx.prefix.length, checkedAgainstFile };
}

/** One file of the body with a key schedule: only its chunks, and its signed hash verified before this resolves. */
export async function openFileWithKeys(i: {
  keys: KeySchedule;
  bodyCtx: Uint8Array;
  manifest: Pick<ManifestV2, "body">;
  list: {
    header: ReturnType<typeof decodeBundle>["header"];
    prefixLength: number;
    checkedAgainstFile: boolean;
  };
  fileIndex: number;
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  onData: (piece: Uint8Array) => void | Promise<void>;
  chunkSize?: number;
}): Promise<void> {
  if (!i.list.checkedAgainstFile)
    throw new V2Error("MALFORMED", "the file list was not checked against the file");
  const f = i.list.header.files[i.fileIndex];
  if (!f) throw new V2Error("MALFORMED", "no such file");
  const r = chunksOfFile(i.list.header, i.list.prefixLength, i.fileIndex, {
    ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
    chunkCount: i.manifest.body.chunkCount,
    sizePadded: Number(i.manifest.body.sizePadded),
  });
  const h = sha3_256.create();
  let delivered = 0n;
  await openByteRangeWithKeys({
    keys: i.keys,
    bodyCtx: i.bodyCtx,
    chunkCount: i.manifest.body.chunkCount,
    start: r.start,
    end: r.end,
    chunks: i.chunks,
    onData: async (p) => {
      h.update(p);
      delivered += BigInt(p.length);
      await i.onData(p);
    },
    ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
  });
  if (delivered !== f.size)
    throw new V2Error("MALFORMED", "the file is not the size its list says");
  if (!equalCt(h.digest(), f.sha3))
    throw new V2Error("CHUNK_AUTH_FAILED", "the file does not match its recorded hash");
}

/** Previews with their key schedules; the same drop-never-fail policy as `openThumbnailsViaLink`. */
export async function openThumbnailsWithKeys(i: {
  manifest: ManifestV2;
  bodyCtx: Uint8Array;
  thumbKeys: Record<number, KeySchedule>;
  fileCount: number;
  chunksFor: (index: number) => Promise<Uint8Array[] | null>;
}): Promise<OpenedThumbs> {
  const thumbs = new Map<number, Thumb>();
  const dropped: number[] = [];
  for (const ref of i.manifest.sidecars) {
    if (ref.kind !== 2 || ref.index >= i.fileCount) continue;
    try {
      const keys = i.thumbKeys[ref.index];
      const chunks = await i.chunksFor(ref.index);
      if (!keys || !chunks) throw new V2Error("MALFORMED", "no preview data");
      thumbs.set(
        ref.index,
        await openThumbWithKeys({ keys, bodyCtx: i.bodyCtx, chunks, root: ref.root }),
      );
    } catch {
      dropped.push(ref.index);
    }
  }
  return { thumbs, dropped };
}

// ---- sealing in two halves: the signer keeps the DEK, the page encrypts the files (SPEC-BRIDGE §6.5) ----------------------------
/** The key schedules the page encrypts with. No DEK, no roster key. */
export interface PageSealKeys {
  bodyCtx: Uint8Array;
  /** The body salt the manifest will carry (public, but bound into the body key). */
  salt: Uint8Array;
  body: KeySchedule;
  fileIndex: KeySchedule;
  /** For file indexes 0 to 62: the most previews a document can carry beside its file index. */
  thumbs: Record<number, KeySchedule>;
}

export function beginSeal(i: {
  ctx: RoomContext;
  signerRef: SignerRef;
  privacy: 0 | 1;
  prior?: SealDocumentV2Input["prior"];
  chunkSize?: number;
}): { state: SealState; pageKeys: PageSealKeys } {
  const state = newSealState(i);
  const body = bodySchedule(state.dek, state.bodyCtx, state.bodySalt);
  const thumbs: Record<number, KeySchedule> = {};
  for (let k = 0; k < 63; k++) thumbs[k] = thumbnailSchedule(state.dek, state.bodyCtx, k);
  const pageKeys: PageSealKeys = {
    bodyCtx: state.bodyCtx.slice(),
    salt: state.bodySalt.slice(),
    body: { encKey: body.encKey, noncePrefix: body.noncePrefix },
    fileIndex: fileIndexSchedule(state.dek, state.bodyCtx),
    thumbs,
  };
  wipe(body.bodyCommit);
  return { state, pageKeys };
}

export function wipePageSealKeys(k: PageSealKeys): void {
  for (const s of [k.body, k.fileIndex, ...Object.values(k.thumbs)]) wipe(s.encKey, s.noncePrefix);
}

export interface FinishSealInput {
  /** From `sealBundleWithKeys` on the page. */
  body: { chunkCount: number; sizePadded: number; root: Uint8Array; indexHash: Uint8Array };
  fileCount: number;
  fileIndex?: { sizePadded: number; root: Uint8Array };
  thumbs?: Array<{ index: number; sizePadded: number; root: Uint8Array }>;
  /** Already resolved and checked by the caller; this function does not look anyone up. */
  recipients: Recipient[];
  links?: LinkSpec[];
  bodyUris: string[];
  rosterUris?: string[];
  sidecarUris?: string[];
  trailer?: TrailerItem[];
}

export interface FinishedSeal {
  envelopeBytes: Uint8Array;
  manifest: ManifestV2;
  manifestBytes: Uint8Array;
  manifestHash: Uint8Array;
  docId: Uint8Array;
  rosterBlob?: SealedDocumentV2["rosterBlob"];
  /** What the sender keeps to re-wrap later; the DEK and the roster key are not in it. */
  secrets: { roomTagKeys: Map<string, Uint8Array>; linkFetchTokens: Uint8Array[] };
}

/**
 * The signer's half: builds the entries, tags, member tree, links, roster and manifest around the DEK it kept, recomputes
 * the key commitment from that DEK, and has `signMessage` sign the exact message (domain prefix included) ONCE. The state is
 * wiped when this returns or throws: a seal state makes one document.
 */
export async function finishSeal(
  state: SealState,
  fin: FinishSealInput,
  signMessage: (message: Uint8Array) => Uint8Array,
): Promise<FinishedSeal> {
  let signed = 0;
  try {
    const out = await assemble(
      state,
      {
        body: fin.body,
        fileCount: fin.fileCount,
        fileIndex: fin.fileIndex,
        thumbs: fin.thumbs ?? [],
        recipients: fin.recipients,
        links: fin.links,
        bodyUris: fin.bodyUris,
        rosterUris: fin.rosterUris,
        sidecarUris: fin.sidecarUris,
        trailer: fin.trailer,
      },
      (message) => {
        if (++signed > 1) throw new V2Error("INTERNAL_ERROR", "a seal is signed once");
        return signMessage(message);
      },
    );
    return {
      envelopeBytes: out.envelopeBytes,
      manifest: out.manifest,
      manifestBytes: out.manifestBytes,
      manifestHash: out.manifestHash,
      docId: out.docId,
      ...(out.rosterBlob ? { rosterBlob: out.rosterBlob } : {}),
      secrets: {
        roomTagKeys: out.secrets.roomTagKeys,
        linkFetchTokens: out.secrets.linkFetchTokens,
      },
    };
  } finally {
    wipeSealState(state);
  }
}
