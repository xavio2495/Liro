import { shake256 } from "@qorechain/pqc";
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
export const DOMAIN_SIGNATURE = "liro/v1/manifest-sig";
export const DOMAIN_MANIFEST_HASH = "liro/v1/manifest-hash";
export const DOMAIN_MEMBER_KEY = "liro/v1/member-key";
export const DOMAIN_MEMBER_SET = "liro/v1/member-set";
export const DOMAIN_CONTEXT = "liro/v1/context";
export const DOMAIN_WRAP = "liro/v1/wrap";
export const DOMAIN_BODY_HASH = "liro/v1/body-hash";
export const DOMAIN_KEY_COMMIT = "liro/v1/key-commit";
/** Prefix of the QoreSeal `purpose` for each wrap: `liro/v1:` + 64 hex chars (QoreSeal's charset has no `_`). */
export const WRAP_PURPOSE_PREFIX = "liro/v1:";

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });

export class Writer {
  private parts: Uint8Array[] = [];
  u8(n: number): this {
    this.parts.push(Uint8Array.of(n & 0xff));
    return this;
  }
  u32(n: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n);
    this.parts.push(b);
    return this;
  }
  u64(n: bigint): this {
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

/** H(ek ‖ x25519 pk): what a manifest records as "this member's keys". */
export function memberKeyHash(mlkemPublicKey: Uint8Array, x25519PublicKey: Uint8Array): Uint8Array {
  return hash(DOMAIN_MEMBER_KEY, mlkemPublicKey, x25519PublicKey);
}

/** H(sorted (address, keyHash) list). Throws on duplicates. Input order does not matter. */
export function memberSetDigest(
  members: ReadonlyArray<Pick<ManifestMember, "address" | "keyHash">>,
): Uint8Array {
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

/** H(chainId, appId, purpose, docId, epoch, memberSetDigest): the context every wrap and the body are bound to. */
export function contextHash(ctx: DocContext, setDigest: Uint8Array): Uint8Array {
  const w = new Writer()
    .str(ctx.chainId)
    .str(ctx.appId)
    .str(ctx.purpose)
    .bytes(ctx.docId)
    .u64(ctx.epoch)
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

/** H(body ciphertext incl. tag). */
export function bodyHash(bodyCiphertext: Uint8Array): Uint8Array {
  return hash(DOMAIN_BODY_HASH, bodyCiphertext);
}

/**
 * Canonical manifest bytes, field order fixed:
 *   str(DOMAIN_MANIFEST) u8(version) str(chainId) str(appId) str(purpose) bytes(docId) u64(epoch)
 *   str(uploader) bytes(memberSetDigest) u32(n) { str(address) bytes(keyHash) bytes(entry) }×n
 *   bytes(body.nonce) bytes(body.hash) u64(body.size) str(body.uri) bytes(keyCommitment) u64(createdAt)
 * Members must already be sorted by `compareAddresses` (encode throws otherwise: one encoding per manifest).
 */
export function encodeManifest(m: Manifest): Uint8Array {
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
  return { manifest, signature };
}
