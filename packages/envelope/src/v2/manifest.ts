// Manifest v2 (SPEC-ENVELOPE-V2 §10): one canonical encoding per manifest, the anchor hash, and the hedged ML-DSA-87
// signature over `str("liro/v2/manifest-sig") ‖ manifestBytes`. The decoder checks every range, ordering and size rule,
// then re-encodes what it parsed and refuses any difference: nothing non-canonical is ever signed, hashed or accepted.
import { domain } from "../domains.js";
import { concat, equalCt } from "./bytes.js";
import { R, W } from "./codec.js";
import { ENTRY_LEN } from "./constants.js";
import { V2Error } from "./errors.js";
import { hashPure } from "./hash.js";
import { CHUNK_SIZE, isPaddedSize, isThumbSize } from "./padding.js";
import { compareLeaves, memberRootCommitment } from "./tree.js";

export const FORMAT_VERSION = 2;
export const MAGIC = Uint8Array.of(0x4c, 0x49, 0x52, 0x4f); // "LIRO"
export const MAX_MEMBERS = 1024;
export const MAX_LEAVES = 4096;
export const MAX_LINKS = 256;
export const MAX_SIDECARS = 64;
export const MAX_URIS = 4;
export const BUCKETS = [4, 8, 16, 32, 64, 128, 256, 512, 1024] as const;
export const PRIVACY = { open: 0, hidden: 1 } as const;
const ZERO32 = new Uint8Array(32);

const CHAIN_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const APP_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/;
const PURPOSE_RE = /^[a-z0-9][a-z0-9._/-]{0,63}$/;
const URI_RE = /^(?:liro\+https|ipfs):\/\/[\x21-\x7e]{1,2000}$/;
const QOR_RE = /^qor1[0-9a-z]{38}$/;

export type SignerRef =
  | { kind: 1; account: string }
  | { kind: 2; account: string; deviceCardHash: Uint8Array }
  | { kind: 3; publicKey: Uint8Array };

export interface MemberRecord {
  /** 16 bytes: a KMAC tag for a known member, random for first contact and for dummies (never zeros). */
  tag: Uint8Array;
  entry: Uint8Array;
  /** Only in an open-roster document. */
  open?: {
    address: string;
    keyHash: Uint8Array;
    salt: Uint8Array;
    cardHash: Uint8Array;
    expiresAt: bigint;
  };
}

export interface LinkRecord {
  linkId: Uint8Array;
  mode: 1 | 2 | 3;
  expiresAt: bigint;
  argon2?: { mKiB: number; t: number; p: number; salt: Uint8Array };
  wrap: Uint8Array;
}

export interface BlobRef {
  sizePadded: bigint;
  root: Uint8Array;
  uris: string[];
}
export interface BodyRef extends BlobRef {
  contentId: Uint8Array;
  bodyAuthor: Uint8Array;
  salt: Uint8Array;
  chunkSize: number;
  chunkCount: number;
  indexHash: Uint8Array;
}
export interface SidecarRef extends BlobRef {
  kind: number;
  index: number;
}
export interface RosterRef extends BlobRef {
  /** 0 = none (a link-only document), 1 = clear, 2 = sealed. */
  kind: 0 | 1 | 2;
}

export interface ManifestV2 {
  chainId: string;
  evmChainId: bigint;
  contract: Uint8Array;
  roomId: Uint8Array;
  /** 32 zero bytes at epoch 0; the epoch-0 docId from epoch 1 on. */
  docIdField: Uint8Array;
  docNonce: Uint8Array;
  appId: string;
  purpose: string;
  epoch: bigint;
  prevManifestHash: Uint8Array;
  privacyMode: 0 | 1;
  signer: SignerRef;
  memberRoot: Uint8Array;
  bucket: number;
  leaves: Uint8Array[];
  members: MemberRecord[];
  links: LinkRecord[];
  body: BodyRef;
  sidecars: SidecarRef[];
  roster: RosterRef;
  rosterRoot: Uint8Array;
  rosterKeyCommit: Uint8Array;
  bodyCommit: Uint8Array;
}

const bad = (code: ConstructorParameters<typeof V2Error>[0], msg: string) => new V2Error(code, msg);

function writeUris(w: W, uris: string[]) {
  if (uris.length > MAX_URIS) throw new RangeError("at most 4 uris");
  w.u8(uris.length);
  for (const u of uris) {
    if (!URI_RE.test(u))
      throw new RangeError("a uri must be liro+https:// or ipfs:// followed by printable ASCII");
    w.str(u);
  }
}
function readUris(r: R): string[] {
  const n = r.u8();
  if (n > MAX_URIS) throw bad("TOO_LARGE", "too many uris");
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const u = r.str(2100);
    if (!URI_RE.test(u)) throw bad("MALFORMED", "a uri is not allowed");
    out.push(u);
  }
  return out;
}

export function writeSigner(w: W, s: SignerRef) {
  w.u8(s.kind);
  if (s.kind === 1) w.str(s.account);
  else if (s.kind === 2) w.str(s.account).fixed(s.deviceCardHash, 32, "deviceCardHash");
  else w.bytes(s.publicKey);
}
export function readSigner(r: R): SignerRef {
  const kind = r.u8();
  if (kind === 1) return { kind, account: r.str(64) };
  if (kind === 2) return { kind, account: r.str(64), deviceCardHash: r.fixed(32) };
  if (kind === 3) return { kind, publicKey: r.bytes(2592) };
  throw bad("MALFORMED", "unknown signer kind");
}

/** The canonical manifest bytes. Throws on anything the decoder would refuse (so nothing invalid is signed). */
export function encodeManifest(m: ManifestV2): Uint8Array {
  const w = new W();
  w.str(domain("MANIFEST")).u8(FORMAT_VERSION);
  w.str(m.chainId)
    .u64(m.evmChainId)
    .fixed(m.contract, 20, "contract")
    .fixed(m.roomId, 32, "roomId");
  w.fixed(m.docIdField, 32, "docIdField").fixed(m.docNonce, 16, "docNonce");
  w.str(m.appId).str(m.purpose);
  w.u64(m.epoch).fixed(m.prevManifestHash, 32, "prevManifestHash").u8(m.privacyMode);
  writeSigner(w, m.signer);
  w.fixed(m.memberRoot, 32, "memberRoot").u32(m.bucket).u32(m.leaves.length);
  for (const l of m.leaves) w.fixed(l, 32, "leaf");
  w.u32(m.members.length);
  for (const mem of m.members) {
    w.fixed(mem.tag, 16, "tag");
    if (m.privacyMode === 0) {
      const o = mem.open;
      if (!o) throw new RangeError("an open-roster member needs its clear fields");
      w.str(o.address)
        .fixed(o.keyHash, 32, "keyHash")
        .fixed(o.salt, 16, "salt")
        .fixed(o.cardHash, 32, "cardHash")
        .u64(o.expiresAt);
    } else if (mem.open) throw new RangeError("a hidden-roster member has no clear fields");
    w.bytes(mem.entry);
  }
  w.u32(m.links.length);
  for (const l of m.links) {
    w.fixed(l.linkId, 16, "linkId").u8(l.mode).u64(l.expiresAt);
    if (l.mode !== 1) {
      const a = l.argon2;
      if (!a) throw new RangeError("a password link needs Argon2 parameters");
      w.u32(a.mKiB).u32(a.t).u32(a.p).fixed(a.salt, 16, "argon2 salt");
    }
    w.bytes(l.wrap);
  }
  const b = m.body;
  w.fixed(b.contentId, 16, "contentId")
    .fixed(b.bodyAuthor, 32, "bodyAuthor")
    .fixed(b.salt, 16, "body salt");
  w.u32(b.chunkSize)
    .u32(b.chunkCount)
    .u64(b.sizePadded)
    .fixed(b.root, 32, "body root")
    .fixed(b.indexHash, 32, "indexHash");
  writeUris(w, b.uris);
  w.u32(m.sidecars.length);
  for (const s of m.sidecars) {
    w.u8(s.kind).u32(s.index).u64(s.sizePadded).fixed(s.root, 32, "sidecar root");
    writeUris(w, s.uris);
  }
  w.u8(m.roster.kind).u64(m.roster.sizePadded).fixed(m.roster.root, 32, "roster sidecar root");
  writeUris(w, m.roster.uris);
  w.fixed(m.rosterRoot, 32, "rosterRoot")
    .fixed(m.rosterKeyCommit, 32, "rosterKeyCommit")
    .fixed(m.bodyCommit, 32, "bodyCommit");
  return w.done();
}

/** Parses canonical manifest bytes: every rule, every ceiling, then a byte-for-byte re-encode. */
export function decodeManifest(bytes: Uint8Array): ManifestV2 {
  const r = new R(bytes);
  if (r.str(64) !== domain("MANIFEST")) throw bad("UNSUPPORTED_FORMAT", "not a v2 manifest");
  if (r.u8() !== FORMAT_VERSION) throw bad("UNSUPPORTED_FORMAT", "unsupported manifest version");
  const chainId = r.str(64);
  const evmChainId = r.u64();
  const contract = r.fixed(20);
  const roomId = r.fixed(32);
  const docIdField = r.fixed(32);
  const docNonce = r.fixed(16);
  const appId = r.str(32);
  const purpose = r.str(64);
  const epoch = r.u64();
  const prevManifestHash = r.fixed(32);
  const pm = r.u8();
  if (pm !== 0 && pm !== 1) throw bad("MALFORMED", "unknown privacy mode");
  const signer = readSigner(r);
  const memberRootField = r.fixed(32);
  const bucket = r.u32();
  const leafCount = r.count(MAX_LEAVES, "leaves");
  const leaves: Uint8Array[] = [];
  for (let i = 0; i < leafCount; i++) leaves.push(r.fixed(32));
  const memberCount = r.count(MAX_MEMBERS, "members");
  const members: MemberRecord[] = [];
  for (let i = 0; i < memberCount; i++) {
    const tag = r.fixed(16);
    let open: MemberRecord["open"];
    if (pm === 0) {
      open = {
        address: r.str(64),
        keyHash: r.fixed(32),
        salt: r.fixed(16),
        cardHash: r.fixed(32),
        expiresAt: r.u64(),
      };
    }
    const entry = r.bytes(ENTRY_LEN);
    members.push({ tag, entry, ...(open ? { open } : {}) });
  }
  const linkCount = r.count(MAX_LINKS, "links");
  const links: LinkRecord[] = [];
  for (let i = 0; i < linkCount; i++) {
    const linkId = r.fixed(16);
    const mode = r.u8();
    if (mode !== 1 && mode !== 2 && mode !== 3) throw bad("MALFORMED", "unknown link mode");
    const expiresAt = r.u64();
    let argon2: LinkRecord["argon2"];
    if (mode !== 1) argon2 = { mKiB: r.u32(), t: r.u32(), p: r.u32(), salt: r.fixed(16) };
    links.push({ linkId, mode, expiresAt, ...(argon2 ? { argon2 } : {}), wrap: r.bytes(64) });
  }
  const body: BodyRef = {
    contentId: r.fixed(16),
    bodyAuthor: r.fixed(32),
    salt: r.fixed(16),
    chunkSize: r.u32(),
    chunkCount: r.u32(),
    sizePadded: r.u64(),
    root: r.fixed(32),
    indexHash: r.fixed(32),
    uris: [],
  };
  body.uris = readUris(r);
  const sidecarCount = r.count(MAX_SIDECARS, "sidecars");
  const sidecars: SidecarRef[] = [];
  for (let i = 0; i < sidecarCount; i++) {
    const s: SidecarRef = {
      kind: r.u8(),
      index: r.u32(),
      sizePadded: r.u64(),
      root: r.fixed(32),
      uris: [],
    };
    s.uris = readUris(r);
    sidecars.push(s);
  }
  const rk = r.u8();
  if (rk !== 0 && rk !== 1 && rk !== 2) throw bad("MALFORMED", "unknown roster kind");
  const roster: RosterRef = { kind: rk, sizePadded: r.u64(), root: r.fixed(32), uris: [] };
  roster.uris = readUris(r);
  const rosterRoot = r.fixed(32);
  const rosterKeyCommit = r.fixed(32);
  const bodyCommit = r.fixed(32);
  r.end();

  const m: ManifestV2 = {
    chainId,
    evmChainId,
    contract,
    roomId,
    docIdField,
    docNonce,
    appId,
    purpose,
    epoch,
    prevManifestHash,
    privacyMode: pm,
    signer,
    memberRoot: memberRootField,
    bucket,
    leaves,
    members,
    links,
    body,
    sidecars,
    roster,
    rosterRoot,
    rosterKeyCommit,
    bodyCommit,
  };
  validateManifest(m);
  let again: Uint8Array;
  try {
    again = encodeManifest(m);
  } catch {
    throw bad("NON_CANONICAL", "the manifest cannot be re-encoded");
  }
  if (!equalCt(again, bytes))
    throw bad("NON_CANONICAL", "the manifest is not in its one canonical form");
  return m;
}

const isZero = (b: Uint8Array) => equalCt(b, ZERO32.subarray(0, b.length));

/** The structural rules of §10.1 (everything that needs no chain, no key and no network). */
export function validateManifest(m: ManifestV2): void {
  if (!CHAIN_RE.test(m.chainId)) throw bad("MALFORMED", "invalid chainId");
  if (!APP_RE.test(m.appId)) throw bad("MALFORMED", "invalid appId");
  if (!PURPOSE_RE.test(m.purpose)) throw bad("MALFORMED", "invalid purpose");
  if (m.signer.kind !== 3 && !QOR_RE.test(m.signer.account))
    throw bad("MALFORMED", "invalid signer account");
  if ((m.epoch === 0n) !== isZero(m.docIdField))
    throw bad("DOC_ID_MISMATCH", "docIdField must be zero exactly at epoch 0");
  if ((m.epoch === 0n) !== isZero(m.prevManifestHash))
    throw bad("MALFORMED", "prevManifestHash must be zero exactly at epoch 0");
  if (m.body.chunkSize !== CHUNK_SIZE) throw bad("MALFORMED", "chunkSize must be 1 MiB");
  if (m.body.chunkCount < 1) throw bad("MALFORMED", "a body has at least one chunk");
  if (m.leaves.length < 1 || (m.leaves.length & (m.leaves.length - 1)) !== 0)
    throw bad("MALFORMED", "the leaf count must be a power of two");
  for (let i = 1; i < m.leaves.length; i++) {
    if (compareLeaves(m.leaves[i - 1] as Uint8Array, m.leaves[i] as Uint8Array) >= 0)
      throw bad("NON_CANONICAL", "leaves must be strictly ascending");
  }
  if (!equalCt(memberRootCommitment(m.leaves), m.memberRoot))
    throw bad("LEAF_NOT_IN_ROOT", "memberRoot does not match the leaves");
  for (const t of m.members) {
    if (isZero(t.tag)) throw bad("MALFORMED", "a tag must never be all zeros");
    if (t.entry.length !== ENTRY_LEN) throw bad("MALFORMED", "an entry has the wrong length");
  }
  if (m.privacyMode === 1) {
    if (!(BUCKETS as readonly number[]).includes(m.bucket) || m.members.length !== m.bucket) {
      throw bad("MALFORMED", "a hidden roster has exactly one entry per bucket slot");
    }
  } else {
    if (m.bucket !== m.members.length)
      throw bad("MALFORMED", "an open roster lists exactly its members");
    for (let i = 1; i < m.members.length; i++) {
      if ((m.members[i - 1]?.open?.address ?? "") >= (m.members[i]?.open?.address ?? ""))
        throw bad("NON_CANONICAL", "open members must be sorted by address, without repeats");
    }
  }
  for (let i = 1; i < m.links.length; i++) {
    if (compareLeaves(padTo32(m.links[i - 1]?.linkId), padTo32(m.links[i]?.linkId)) >= 0)
      throw bad("NON_CANONICAL", "links must be sorted by id, without repeats");
  }
  for (const l of m.links) {
    if (l.mode === 1 ? l.argon2 !== undefined : l.argon2 === undefined)
      throw bad("MALFORMED", "Argon2 parameters belong to password links only");
    if (l.wrap.length !== 48) throw bad("MALFORMED", "a link wrap is 48 bytes");
  }
  for (let i = 1; i < m.sidecars.length; i++) {
    const a = m.sidecars[i - 1] as SidecarRef;
    const b = m.sidecars[i] as SidecarRef;
    if (a.kind > b.kind || (a.kind === b.kind && a.index >= b.index))
      throw bad("NON_CANONICAL", "sidecars must be in ascending (kind, index) order");
  }
  let indexes = 0;
  for (const s of m.sidecars) {
    if (s.kind !== 2 && s.kind !== 3)
      throw bad("MALFORMED", "a sidecar is a thumbnail (2) or the file index (3)");
    if (s.kind === 2 && !isThumbSize(Number(s.sizePadded)))
      throw bad("MALFORMED", "a preview is not one of the allowed sizes");
    if (s.kind === 3) {
      indexes++;
      if (s.index !== 0) throw bad("MALFORMED", "the file index is sidecar 0");
      if (!isPaddedSize("index", Number(s.sizePadded)))
        throw bad("MALFORMED", "the file index is not one of the allowed sizes");
    }
  }
  if (indexes > 1) throw bad("MALFORMED", "a document has one file index");
  if (
    m.roster.kind === 0 &&
    (m.roster.uris.length !== 0 ||
      m.roster.sizePadded !== 0n ||
      !isZero(m.roster.root) ||
      !isZero(m.rosterRoot) ||
      !isZero(m.rosterKeyCommit))
  ) {
    throw bad("MALFORMED", "a document without a roster has zero roster fields");
  }
  if (m.privacyMode === 0 && !isZero(m.rosterKeyCommit))
    throw bad("MALFORMED", "an open roster has no roster key commitment");
  // the impossible combinations: a "hidden" document whose roster is clear (members would never learn), an open one whose
  // roster is sealed, or a roster key commitment that does not belong to a sealed roster
  if (m.privacyMode === 1 && m.roster.kind === 1)
    throw bad("MALFORMED", "a hidden-roster document cannot have a clear roster");
  if (m.privacyMode === 0 && m.roster.kind === 2)
    throw bad("MALFORMED", "an open-roster document cannot have a sealed roster");
  if ((m.roster.kind === 2) === isZero(m.rosterKeyCommit))
    throw bad(
      "MALFORMED",
      "a roster key commitment belongs to a sealed roster, and a sealed roster needs one",
    );
}

const padTo32 = (b: Uint8Array | undefined): Uint8Array => {
  const out = new Uint8Array(32);
  if (b) out.set(b);
  return out;
};

/** The value anchored on chain: excludes the signature and the trailer. */
export const manifestHashOfBytes = (manifestBytes: Uint8Array): Uint8Array =>
  hashPure("MANIFEST_HASH", manifestBytes);
export const manifestHashOf = (m: ManifestV2): Uint8Array => manifestHashOfBytes(encodeManifest(m));

/** The canonical encoding of a signer reference (SPEC-ENVELOPE-V2 §10.3) and its hash (`signerHash`). */
export const encodeSignerRef = (s: SignerRef): Uint8Array => {
  const w = new W();
  writeSigner(w, s);
  return w.done();
};
export const signerHash = (s: SignerRef): Uint8Array => hashPure("SIGNER", encodeSignerRef(s));

export function decodeSignerRef(bytes: Uint8Array): SignerRef {
  const r = new R(bytes);
  const s = readSigner(r);
  r.end();
  return s;
}
