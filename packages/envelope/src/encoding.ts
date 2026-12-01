import { shake256 } from "@qorechain/pqc";
import { ENVELOPE_VERSION, MAX_RECIPIENTS, parseEnvelope } from "@qorechain/qoreseal";
import { addressFromBytes, parseAddress } from "@qorechain/qoresign";
import { LiroError } from "./errors.js";
import { type DocContext, MANIFEST_VERSION, type Manifest, type ManifestMember } from "./types.js";

/**
 * Canonical byte encoding (all integers big-endian):
 *   u8, u32, u64                       fixed width
 *   bytes(b) = u32(len) ‖ b            length-prefixed
 *   str(s)   = bytes(utf8(s))
 * Every field is length-prefixed or fixed-width, so no two distinct field tuples encode alike.
 * Hashes are SHAKE256 (via @qorechain/pqc), 32-byte output, always over `str(domain) ‖ fields`.
 */
export const HASH_LENGTH = 32;
export const DEK_LENGTH = 32;
export const BODY_NONCE_LENGTH = 12;
export const DOC_ID_LENGTH = 32;

export const DOMAIN_MANIFEST = "liro/v1/manifest";
export const DOMAIN_DOC_ID = "liro/v1/doc-id";
export const DOMAIN_SIGNATURE = "liro/v1/manifest-sig";
export const DOMAIN_MANIFEST_HASH = "liro/v1/manifest-hash";
export const DOMAIN_MEMBER_KEY = "liro/v1/member-key";
export const DOMAIN_MEMBER_SET = "liro/v1/member-set";
export const DOMAIN_CONTEXT = "liro/v1/context";
export const DOMAIN_WRAP = "liro/v1/wrap";
export const DOMAIN_KEY_FINGERPRINT = "liro/v1/mldsa-key-fingerprint";
export const DOMAIN_BODY_HASH = "liro/v1/body-hash";
export const DOMAIN_KEY_COMMIT = "liro/v1/key-commit";
/** Prefix of the QoreSeal `purpose` for each wrap: `liro/v1:` + 64 hex chars (QoreSeal's charset has no `_`). */
export const WRAP_PURPOSE_PREFIX = "liro/v1:";

export const CHAIN_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
export const APP_ID_RE = /^[a-z0-9._-]{1,64}$/;
export const PURPOSE_RE = /^[A-Za-z0-9._:/-]{1,128}$/;
/** Printable ASCII, no spaces: keeps strings free of BOM / lone-surrogate / normalisation ambiguity. */
export const URI_RE = /^[\x21-\x7e]{0,2048}$/;
export const MAX_U64 = (1n << 64n) - 1n;

const te = new TextEncoder();
// ignoreBOM: keep a leading U+FEFF as a character instead of silently stripping it (two wire forms, one string).
const td = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** True for a lowercase, checksum-valid `qor1…` bech32 account address (20 bytes). The only address form Liro accepts. */
export function isCanonicalQorAddress(a: unknown): a is string {
  if (typeof a !== "string" || a !== a.toLowerCase() || !a.startsWith("qor1")) return false;
  try {
    return parseAddress(a).bech32 === a;
  } catch {
    return false;
  }
}

export function assertQorAddress(a: unknown, what = "address"): asserts a is string {
  if (!isCanonicalQorAddress(a)) {
    throw new LiroError(
      "INVALID_ARGUMENT",
      `${what} must be a lowercase, checksum-valid qor1… address`,
    );
  }
}

/** `0x…` (any case) → canonical `qor1…`: same 20 bytes, bech32 prefix `qor`. Use for contract-stored uploaders/members. */
export function evmToQorAddress(evm: string): string {
  if (typeof evm !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(evm)) {
    throw new LiroError("INVALID_ARGUMENT", "expected a 0x… address (20 bytes)");
  }
  const bytes = new Uint8Array(20);
  for (let i = 0; i < 20; i++) bytes[i] = Number.parseInt(evm.slice(2 + i * 2, 4 + i * 2), 16);
  return addressFromBytes(bytes).bech32;
}

/** Canonical `qor1…` → lowercase `0x…`. */
export function qorToEvmAddress(qor: string): string {
  assertQorAddress(qor);
  return parseAddress(qor).hex.toLowerCase();
}

const rangeError = (what: string) => new LiroError("INVALID_ARGUMENT", `${what} out of range`);

export class Writer {
  private parts: Uint8Array[] = [];
  u8(n: number): this {
    if (!Number.isInteger(n) || n < 0 || n > 0xff) throw rangeError("u8");
    this.parts.push(Uint8Array.of(n));
    return this;
  }
  u32(n: number): this {
    if (!Number.isInteger(n) || n < 0 || n > 0xffff_ffff) throw rangeError("u32");
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n);
    this.parts.push(b);
    return this;
  }
  u64(n: bigint): this {
    if (typeof n !== "bigint" || n < 0n || n > MAX_U64) throw rangeError("u64");
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, n);
    this.parts.push(b);
    return this;
  }
  bytes(b: Uint8Array): this {
    this.u32(b.length);
    this.parts.push(b);
    return this;
  }
  str(s: string): this {
    return this.bytes(te.encode(s));
  }
  done(): Uint8Array {
    let len = 0;
    for (const p of this.parts) len += p.length;
    const out = new Uint8Array(len);
    let off = 0;
    for (const p of this.parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }
}

export class Reader {
  private off = 0;
  constructor(private readonly b: Uint8Array) {}
  private take(n: number): Uint8Array {
    if (this.off + n > this.b.length) throw malformed("truncated input");
    const out = this.b.subarray(this.off, this.off + n);
    this.off += n;
    return out;
  }
  u8(): number {
    return this.take(1)[0] as number;
  }
  u32(): number {
    const t = this.take(4);
    return new DataView(t.buffer, t.byteOffset, 4).getUint32(0);
  }
  u64(): bigint {
    const t = this.take(8);
    return new DataView(t.buffer, t.byteOffset, 8).getBigUint64(0);
  }
  bytes(): Uint8Array {
    return this.take(this.u32()).slice();
  }
  str(): string {
    try {
      return td.decode(this.bytes());
    } catch {
      throw malformed("invalid UTF-8");
    }
  }
  end(): void {
    if (this.off !== this.b.length) throw malformed("trailing bytes");
  }
}

function malformed(msg: string): LiroError {
  return new LiroError("MALFORMED_MANIFEST", msg);
}

/** SHAKE256-32 over `str(domain) ‖ bytes(field)…`. */
export function hash(domain: string, ...fields: Uint8Array[]): Uint8Array {
  const w = new Writer().str(domain);
  for (const f of fields) w.bytes(f);
  return shake256(w.done(), HASH_LENGTH);
}

const cmp = (a: Uint8Array, b: Uint8Array): number => {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = (a[i] as number) - (b[i] as number);
    if (d !== 0) return d;
  }
  return a.length - b.length;
};

/** Bytewise order of the UTF-8 address: THE canonical member order. */
export function compareAddresses(a: string, b: string): number {
  return cmp(te.encode(a), te.encode(b));
}

/** A document label starts with a letter or digit, so a flag such as `--broadcast` can never be read as one. */
export const DOC_LABEL_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

/** Human label (`[a-z0-9][a-z0-9._-]{0,63}`) → 32-byte docId: H("liro/v1/doc-id", utf8(label)). The contract stores the bytes32. */
export function docIdFromLabel(label: string): Uint8Array {
  if (typeof label !== "string" || !DOC_LABEL_RE.test(label)) {
    throw new LiroError(
      "INVALID_ARGUMENT",
      "document label must match [a-z0-9][a-z0-9._-]{0,63} (it cannot start with - or .)",
    );
  }
  return hash(DOMAIN_DOC_ID, te.encode(label));
}

/** H(ek ‖ x25519 pk): what a manifest records as "this member's keys". */
export function memberKeyHash(mlkemPublicKey: Uint8Array, x25519PublicKey: Uint8Array): Uint8Array {
  return hash(DOMAIN_MEMBER_KEY, mlkemPublicKey, x25519PublicKey);
}

/** H(sorted (address, keyHash) list). Throws on duplicates. Input order does not matter. */
export function memberSetDigest(
  members: ReadonlyArray<Pick<ManifestMember, "address" | "keyHash">>,
): Uint8Array {
  for (const m of members) assertQorAddress(m.address, "member address");
  const sorted = [...members].sort((a, b) => compareAddresses(a.address, b.address));
  for (let i = 1; i < sorted.length; i++) {
    if ((sorted[i - 1] as ManifestMember).address === (sorted[i] as ManifestMember).address) {
      throw new LiroError("INVALID_ARGUMENT", "duplicate member address");
    }
  }
  const w = new Writer().u32(sorted.length);
  for (const m of sorted) w.str(m.address).bytes(m.keyHash);
  return hash(DOMAIN_MEMBER_SET, w.done());
}

/** H(chainId, appId, purpose, docId, epoch, uploader, memberSetDigest): the context every wrap and the body are bound to. */
export function contextHash(ctx: DocContext, uploader: string, setDigest: Uint8Array): Uint8Array {
  const w = new Writer()
    .str(ctx.chainId)
    .str(ctx.appId)
    .str(ctx.purpose)
    .bytes(ctx.docId)
    .u64(ctx.epoch)
    .str(uploader)
    .bytes(setDigest);
  return hash(DOMAIN_CONTEXT, w.done());
}

/** The per-recipient transcript: context + this member's address and key hash. */
export function wrapTranscript(
  ctxHash: Uint8Array,
  address: string,
  keyHash: Uint8Array,
): Uint8Array {
  return hash(DOMAIN_WRAP, ctxHash, te.encode(address), keyHash);
}

/** The `purpose` string passed to QoreSeal, so its HKDF info (`qorechain-kem-v1|chainId|purpose`) carries the transcript. */
export function wrapPurpose(transcript: Uint8Array): string {
  let hex = "";
  for (const b of transcript) hex += b.toString(16).padStart(2, "0");
  return `${WRAP_PURPOSE_PREFIX}${hex}`;
}

/** H("liro/v1/key-commit" ‖ DEK): key commitment. */
export function keyCommitment(dek: Uint8Array): Uint8Array {
  return hash(DOMAIN_KEY_COMMIT, dek);
}

/** 0x-hex fingerprint of an ML-DSA-87 public key: what a pin ("this room's owner signs with THIS key") compares. */
export function mldsaKeyFingerprint(publicKey: Uint8Array): string {
  let hex = "0x";
  for (const b of hash(DOMAIN_KEY_FINGERPRINT, publicKey)) hex += b.toString(16).padStart(2, "0");
  return hex;
}

/** H(body ciphertext incl. tag). */
export function bodyHash(bodyCiphertext: Uint8Array): Uint8Array {
  return hash(DOMAIN_BODY_HASH, bodyCiphertext);
}

const bad = (msg: string) => new LiroError("INVALID_ARGUMENT", msg);
function fixed(b: unknown, len: number, what: string): void {
  if (!(b instanceof Uint8Array) || b.length !== len) throw bad(`${what} must be ${len} bytes`);
}

/** AES-256-GCM tag bytes: a wrapped 32-byte DEK is DEK_LENGTH + this. */
const GCM_TAG_LENGTH = 16;

/**
 * Every member entry must be a QoreSeal envelope in HYBRID mode (ML-KEM-1024 + X25519), one named recipient, wrapping
 * exactly one DEK. An ML-KEM-only entry would drop the classical hedge and must never pass as authentic, so it is
 * refused here, where every encode, decode, seal, open and public check goes through.
 */
function assertHybridEntry(entry: Uint8Array): void {
  let p: ReturnType<typeof parseEnvelope>;
  try {
    p = parseEnvelope(entry);
  } catch {
    throw bad("member entry is not a QoreSeal envelope");
  }
  if (p.version !== ENVELOPE_VERSION) throw bad("member entry has an unsupported QoreSeal version");
  if (p.mode !== "hybrid")
    throw bad("member entry is not hybrid (ML-KEM + X25519): refusing a downgrade");
  if (p.anonymous) throw bad("member entry is anonymous");
  if (p.entries.length !== 1) throw bad("member entry must wrap to exactly one recipient");
  const e = p.entries[0];
  if (!e?.x25519Ciphertext || e.x25519Ciphertext.length !== 32) {
    throw bad("member entry has no X25519 part");
  }
  if (p.ciphertext.length !== DEK_LENGTH + GCM_TAG_LENGTH) {
    throw bad("member entry does not wrap exactly one 32-byte key");
  }
}

/** Field-level validity (charsets, lengths, ranges, canonical addresses). `encodeManifest` runs it, so nothing invalid is ever signed or hashed. */
export function validateManifest(m: Manifest): void {
  if (m.version !== MANIFEST_VERSION) throw bad("unsupported manifest version");
  if (!CHAIN_ID_RE.test(m.chainId)) throw bad("invalid chainId");
  if (!APP_ID_RE.test(m.appId)) throw bad("invalid appId");
  if (!PURPOSE_RE.test(m.purpose)) throw bad("invalid purpose");
  fixed(m.docId, DOC_ID_LENGTH, "docId");
  assertQorAddress(m.uploader, "uploader");
  fixed(m.memberSetDigest, HASH_LENGTH, "memberSetDigest");
  if (m.members.length < 1) throw bad("at least one member is required");
  if (m.members.length > MAX_RECIPIENTS) throw bad(`at most ${MAX_RECIPIENTS} members are allowed`);
  for (const mem of m.members) {
    assertQorAddress(mem.address, "member address");
    fixed(mem.keyHash, HASH_LENGTH, "keyHash");
    if (!(mem.entry instanceof Uint8Array) || mem.entry.length === 0)
      throw bad("member entry is empty");
    assertHybridEntry(mem.entry);
  }
  fixed(m.body.nonce, BODY_NONCE_LENGTH, "body nonce");
  fixed(m.body.hash, HASH_LENGTH, "body hash");
  if (!Number.isSafeInteger(m.body.size) || m.body.size < 0) throw rangeError("body size");
  if (!URI_RE.test(m.body.uri))
    throw bad("body uri must be printable ASCII without spaces (max 2048)");
  fixed(m.keyCommitment, HASH_LENGTH, "keyCommitment");
}

/**
 * Canonical manifest bytes, field order fixed:
 *   str(DOMAIN_MANIFEST) u8(version) str(chainId) str(appId) str(purpose) bytes(docId) u64(epoch)
 *   str(uploader) bytes(memberSetDigest) u32(n) { str(address) bytes(keyHash) bytes(entry) }×n
 *   bytes(body.nonce) bytes(body.hash) u64(body.size) str(body.uri) bytes(keyCommitment) u64(createdAt)
 * Members must already be sorted by `compareAddresses` (encode throws otherwise: one encoding per manifest).
 */
export function encodeManifest(m: Manifest): Uint8Array {
  validateManifest(m);
  const w = new Writer()
    .str(DOMAIN_MANIFEST)
    .u8(m.version)
    .str(m.chainId)
    .str(m.appId)
    .str(m.purpose)
    .bytes(m.docId)
    .u64(m.epoch)
    .str(m.uploader)
    .bytes(m.memberSetDigest)
    .u32(m.members.length);
  for (let i = 0; i < m.members.length; i++) {
    const mem = m.members[i] as ManifestMember;
    if (i > 0 && compareAddresses((m.members[i - 1] as ManifestMember).address, mem.address) >= 0) {
      throw new LiroError("INVALID_ARGUMENT", "members must be sorted by address and unique");
    }
    w.str(mem.address).bytes(mem.keyHash).bytes(mem.entry);
  }
  return w
    .bytes(m.body.nonce)
    .bytes(m.body.hash)
    .u64(BigInt(m.body.size))
    .str(m.body.uri)
    .bytes(m.keyCommitment)
    .u64(m.createdAt)
    .done();
}

/** Strict inverse of `encodeManifest`: wrong domain/version, bad lengths, unsorted members or trailing bytes throw MALFORMED_MANIFEST. */
export function decodeManifest(bytes: Uint8Array): Manifest {
  const m = parseManifest(bytes);
  // One wire form per manifest: whatever parsed must re-encode to exactly the input bytes.
  let again: Uint8Array;
  try {
    again = encodeManifest(m);
  } catch (e) {
    throw malformed(e instanceof Error ? e.message : "invalid manifest");
  }
  if (again.length !== bytes.length || again.some((b, i) => b !== bytes[i])) {
    throw malformed("non-canonical encoding");
  }
  return m;
}

function parseManifest(bytes: Uint8Array): Manifest {
  const r = new Reader(bytes);
  if (r.str() !== DOMAIN_MANIFEST) throw malformed("wrong manifest domain");
  const version = r.u8();
  if (version !== MANIFEST_VERSION) throw malformed(`unsupported manifest version ${version}`);
  const chainId = r.str();
  const appId = r.str();
  const purpose = r.str();
  const docId = r.bytes();
  if (docId.length !== DOC_ID_LENGTH) throw malformed("docId length");
  const epoch = r.u64();
  const uploader = r.str();
  const setDigest = r.bytes();
  if (setDigest.length !== HASH_LENGTH) throw malformed("memberSetDigest length");
  const n = r.u32();
  if (n > MAX_RECIPIENTS) throw malformed(`more than ${MAX_RECIPIENTS} members`);
  const members: ManifestMember[] = [];
  for (let i = 0; i < n; i++) {
    const address = r.str();
    const keyHash = r.bytes();
    if (keyHash.length !== HASH_LENGTH) throw malformed("keyHash length");
    const entry = r.bytes();
    const prev = members[i - 1];
    if (prev && compareAddresses(prev.address, address) >= 0)
      throw malformed("members not sorted/unique");
    members.push({ address, keyHash, entry });
  }
  const nonce = r.bytes();
  if (nonce.length !== BODY_NONCE_LENGTH) throw malformed("body nonce length");
  const bHash = r.bytes();
  if (bHash.length !== HASH_LENGTH) throw malformed("body hash length");
  const size = r.u64();
  if (size > BigInt(Number.MAX_SAFE_INTEGER)) throw malformed("body size");
  const uri = r.str();
  const commit = r.bytes();
  if (commit.length !== HASH_LENGTH) throw malformed("keyCommitment length");
  const createdAt = r.u64();
  r.end();
  return {
    version: MANIFEST_VERSION,
    chainId,
    appId,
    purpose,
    docId,
    epoch,
    uploader,
    memberSetDigest: setDigest,
    members,
    body: { nonce, hash: bHash, size: Number(size), uri },
    keyCommitment: commit,
    createdAt,
  };
}

/** The exact bytes ML-DSA-87 signs: str(DOMAIN_SIGNATURE) ‖ encodeManifest. Domain + version live inside the signed bytes. */
export function manifestSignBytes(m: Manifest): Uint8Array {
  const dom = new Writer().str(DOMAIN_SIGNATURE).done();
  const body = encodeManifest(m);
  const out = new Uint8Array(dom.length + body.length);
  out.set(dom, 0);
  out.set(body, dom.length);
  return out;
}

/** H(canonical manifest): the value anchored on-chain per docId (`expectedManifestHash`). Excludes the signature. */
export function manifestHash(m: Manifest): Uint8Array {
  return hash(DOMAIN_MANIFEST_HASH, encodeManifest(m));
}

/** Wire form of an envelope: bytes(manifest) ‖ bytes(signature). */
export function encodeEnvelope(e: { manifest: Manifest; signature: Uint8Array }): Uint8Array {
  return new Writer().bytes(encodeManifest(e.manifest)).bytes(e.signature).done();
}

export function decodeEnvelope(bytes: Uint8Array): { manifest: Manifest; signature: Uint8Array } {
  const r = new Reader(bytes);
  const manifest = decodeManifest(r.bytes());
  const signature = r.bytes();
  r.end();
  // decodeManifest already proved the manifest part canonical; the framing is fixed-form, so this is canonical too.
  return { manifest, signature };
}
