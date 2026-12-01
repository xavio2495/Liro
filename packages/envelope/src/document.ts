import { mldsa87, shake256 } from "@qorechain/pqc";
import {
  MAX_RECIPIENTS,
  QoreSealError,
  open as qoreOpen,
  seal as qoreSeal,
  SEED_LENGTH,
  sealKeysFromSeed,
  validateMlkemPublicKey,
  verifyRecipientCard,
} from "@qorechain/qoreseal";
import { sealEntropyLength, sealWithEntropy } from "@qorechain/qoreseal/testing";
import { FILE_LIMITS } from "./config.js";
import {
  APP_ID_RE,
  assertQorAddress,
  BODY_NONCE_LENGTH,
  bodyHash,
  CHAIN_ID_RE,
  compareAddresses,
  contextHash,
  DEK_LENGTH,
  DOC_ID_LENGTH,
  keyCommitment,
  MAX_U64,
  manifestHash,
  manifestSignBytes,
  memberKeyHash,
  memberSetDigest,
  PURPOSE_RE,
  URI_RE,
  wrapPurpose,
  wrapTranscript,
} from "./encoding.js";
import { LiroError } from "./errors.js";
import { gcmDecrypt, gcmEncrypt } from "./native.js";
import { mapLimit } from "./pool.js";
import {
  DEFAULT_MAX_CARD_AGE_MS,
  type DocContext,
  type KeyResolver,
  MANIFEST_VERSION,
  type Manifest,
  type ManifestMember,
  type OpenDocumentParams,
  type OpenedDocument,
  type RegistryEntry,
  type SealDocumentParams,
  type SealedDocument,
} from "./types.js";

/** In `bodyUri`, replaced by the lowercase hex (no 0x) of H(body ciphertext) before the manifest is built. */
export const BODY_HASH_PLACEHOLDER = "{bodyHash}";

/** FIPS 204 ML-DSA-87 sizes. Pinned here so the manifest layer needs no qoresign runtime dependency (a test checks them). */
export const ML_DSA_87_SECRET_KEY_LENGTH = 4896;

/** AES-GCM tag bytes appended to every body ciphertext. */
const GCM_TAG_BYTES = 16;
const CARD_CLOCK_SKEW_MS = 5 * 60 * 1000;
/** Registry lookups in flight at once while resolving recipients. */
const DEFAULT_RESOLVE_CONCURRENCY = 8;
/** Bytes of QoreSeal test entropy for one hybrid, single-recipient seal. */
const ENTRY_ENTROPY = sealEntropyLength("hybrid", 1);

/** Bytes of test entropy `sealDocument` consumes for `n` recipients: 32 (DEK) + 12 (body nonce) + n × 124. */
export function testEntropyLength(n: number): number {
  return DEK_LENGTH + BODY_NONCE_LENGTH + n * ENTRY_ENTROPY;
}

function invalid(msg: string, details?: Record<string, string>): LiroError {
  return new LiroError("INVALID_ARGUMENT", msg, details);
}

/** Resolver failures are transport errors, never "not registered": wrap them so callers can tell the two apart. */
async function resolveEntry(resolver: KeyResolver, address: string): Promise<RegistryEntry | null> {
  try {
    return await resolver.resolve(address);
  } catch (e) {
    throw new LiroError("RESOLVER_FAILED", "key resolver failed", {
      address,
      cause: e instanceof Error ? e.message.slice(0, 200) : "unknown",
    });
  }
}

function checkContext(ctx: DocContext): void {
  if (!CHAIN_ID_RE.test(ctx.chainId)) throw invalid("invalid chainId");
  if (!APP_ID_RE.test(ctx.appId)) throw invalid("invalid appId");
  if (!PURPOSE_RE.test(ctx.purpose)) throw invalid("invalid purpose");
  if (!(ctx.docId instanceof Uint8Array) || ctx.docId.length !== DOC_ID_LENGTH) {
    throw invalid(`docId must be ${DOC_ID_LENGTH} bytes`);
  }
  if (typeof ctx.epoch !== "bigint" || ctx.epoch < 0n || ctx.epoch > MAX_U64) {
    throw invalid("epoch must be a bigint in [0, 2^64)");
  }
}

/** Constant-time equality for secret-derived values (key commitment). Length is public. */
function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= (a[i] as number) ^ (b[i] as number);
  return d === 0;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return ctEqual(a, b);
}

/** Randomness source: either the system CSPRNG or a fixed test stream. */
class Entropy {
  private off = 0;
  constructor(private readonly fixed?: Uint8Array) {}
  take(n: number): Uint8Array {
    if (!this.fixed) return crypto.getRandomValues(new Uint8Array(n));
    if (this.off + n > this.fixed.length) throw invalid("not enough test entropy");
    const out = this.fixed.slice(this.off, this.off + n);
    this.off += n;
    return out;
  }
  get deterministic(): boolean {
    return this.fixed !== undefined;
  }
  assertDrained(): void {
    if (this.fixed && this.off !== this.fixed.length)
      throw invalid("test entropy has unused bytes");
  }
}

/**
 * Seal `plaintext` to `recipients` (addresses), once for the body and once per recipient for the DEK.
 *  1. validate args; resolve every recipient via `resolver` (RECIPIENT_UNRESOLVED), verify its card against the
 *     on-chain keys (RECIPIENT_UNVERIFIED), enforce `maxCardAgeMs` (CARD_TOO_OLD). Never falls back to ML-KEM-only.
 *  2. DEK ← random; body ← AES-256-GCM(DEK, nonce, AAD = contextHash); keyCommitment ← H(DEK).
 *  3. per recipient: QoreSeal.seal(hybrid, plaintext = DEK, purpose = wrapPurpose(transcript), aad = transcript).
 *  4. manifest ← {context, members (sorted), body ref, commitment}; signature ← ML-DSA-87(manifestSignBytes).
 */
export async function sealDocument(params: SealDocumentParams): Promise<SealedDocument> {
  const { context, plaintext, recipients, uploader, resolver } = params;
  checkContext(context);
  if (!(plaintext instanceof Uint8Array)) throw invalid("plaintext must be a Uint8Array");
  const maxBody = params.maxBodyBytes ?? FILE_LIMITS.bodyBytes;
  if (!Number.isFinite(maxBody) || maxBody < 0)
    throw invalid("maxBodyBytes must be a finite, non-negative number");
  if (plaintext.length > maxBody) {
    throw new LiroError("BODY_TOO_LARGE", "plaintext is larger than the in-memory limit", {
      size: String(plaintext.length),
      limit: String(maxBody),
    });
  }
  if (!Array.isArray(recipients) || recipients.length === 0 || recipients.length > MAX_RECIPIENTS) {
    throw invalid(`between 1 and ${MAX_RECIPIENTS} recipients are required`);
  }
  for (const r of recipients) assertQorAddress(r, "recipient");
  if (new Set(recipients).size !== recipients.length) throw invalid("duplicate recipient address");
  assertQorAddress(uploader?.address, "uploader.address");
  if (params.bodyUri !== undefined && !URI_RE.test(params.bodyUri)) {
    throw invalid("bodyUri must be printable ASCII without spaces (max 2048)");
  }
  if (
    !(uploader.secretKey instanceof Uint8Array) ||
    uploader.secretKey.length !== ML_DSA_87_SECRET_KEY_LENGTH
  ) {
    throw invalid(
      `uploader.secretKey must be an ML-DSA-87 secret key (${ML_DSA_87_SECRET_KEY_LENGTH} bytes)`,
    );
  }
  const now = params.now ?? Date.now;
  const maxAge = params.maxCardAgeMs ?? DEFAULT_MAX_CARD_AGE_MS;
  const nowMs = now();
  // NaN/negative/Infinity would make `nowMs - issuedMs > maxAge` never true and silently disable the card-age check.
  if (!Number.isFinite(maxAge) || maxAge < 0)
    throw invalid("maxCardAgeMs must be a finite, non-negative number");
  if (!Number.isFinite(nowMs) || nowMs < 0)
    throw invalid("now() must return a finite, non-negative number");
  const entropy = new Entropy(params.testEntropy);
  if (params.testEntropy && params.testEntropy.length !== testEntropyLength(recipients.length)) {
    throw invalid(`testEntropy must be ${testEntropyLength(recipients.length)} bytes`);
  }

  // Each address is asked once, however many times it appears (the uploader is usually a recipient too).
  const asked = new Map<string, Promise<RegistryEntry | null>>();
  const resolveOnce = (address: string) => {
    let p = asked.get(address);
    if (!p) {
      p = resolveEntry(resolver, address);
      asked.set(address, p);
    }
    return p;
  };

  // 0. the signing key must be the one registered on-chain for uploader.address, or nobody could verify the envelope.
  // Fail fast and cheaply here (no signature needed): an ML-DSA secret key carries tr = SHAKE256(public key, 64).
  // The signature made at the end is then verified against the registered key, which is the authoritative check.
  const upReg = await resolveOnce(uploader.address);
  if (!upReg?.mldsaPublicKey) {
    throw new LiroError("UPLOADER_UNRESOLVED", "no ML-DSA-87 key registered for the uploader", {
      address: uploader.address,
    });
  }
  const keyMismatch = () =>
    new LiroError(
      "UPLOADER_KEY_MISMATCH",
      "uploader.secretKey does not match the ML-DSA-87 key registered on-chain for this address",
      { address: uploader.address },
    );
  if (!bytesEqual(uploader.secretKey.subarray(64, 128), shake256(upReg.mldsaPublicKey, 64))) {
    throw keyMismatch();
  }

  // 1. resolve + verify recipients (sorted so entropy order is canonical)
  const sorted = [...recipients].sort(compareAddresses);
  const resolved: Array<{
    address: string;
    mlkemPublicKey: Uint8Array;
    x25519PublicKey: Uint8Array;
    keyHash: Uint8Array;
  }> = [];
  // The lookups are the slow part (network): run them side by side. Checking stays in sorted order, so the first
  // problem reported is the same one every time.
  const regs = await mapLimit(
    sorted,
    params.concurrency ?? DEFAULT_RESOLVE_CONCURRENCY,
    resolveOnce,
  );
  for (const [i, address] of sorted.entries()) {
    const reg = regs[i];
    if (!reg?.mlkemPublicKey || !reg.mldsaPublicKey) {
      throw new LiroError("RECIPIENT_UNRESOLVED", "no registered keys for recipient", {
        address,
        reason: !reg
          ? "not_registered"
          : !reg.mlkemPublicKey
            ? "missing_kem_key"
            : "missing_mldsa_key",
      });
    }
    if (!reg.card) {
      throw new LiroError(
        "RECIPIENT_UNVERIFIED",
        "recipient has no card (hybrid needs one; no ML-KEM-only fallback)",
        {
          address,
          reason: "missing_card",
        },
      );
    }
    if (reg.card.chainId !== context.chainId) {
      throw new LiroError("RECIPIENT_UNVERIFIED", "recipient card is for another chain", {
        address,
        reason: "wrong_chain",
      });
    }
    if (reg.card.address !== address) {
      throw new LiroError("RECIPIENT_UNVERIFIED", "recipient card belongs to another account", {
        address,
        reason: "wrong_address",
      });
    }
    if (reg.card.version !== 1) {
      throw new LiroError("RECIPIENT_UNVERIFIED", "unsupported recipient card version", {
        address,
        reason: "unsupported_version",
      });
    }
    try {
      validateMlkemPublicKey(reg.mlkemPublicKey);
    } catch {
      throw new LiroError("RECIPIENT_UNVERIFIED", "the registered ML-KEM key is not a valid key", {
        address,
        reason: "invalid_registered_kem_key",
      });
    }
    let verified: { mlkemPublicKey: Uint8Array; x25519PublicKey?: Uint8Array };
    try {
      verified = verifyRecipientCard({
        card: reg.card,
        chainId: context.chainId,
        address,
        pqPublicKey: reg.mldsaPublicKey,
        mlkemPublicKey: reg.mlkemPublicKey,
      });
    } catch (e) {
      // QoreSeal reports every card failure as CARD_INVALID and tells them apart only in prose, so we do not
      // parse the prose into a reason: the specific cases we can name are pre-checked above, the rest is this.
      throw new LiroError(
        "RECIPIENT_UNVERIFIED",
        "recipient card does not verify against the on-chain keys",
        {
          address,
          reason: "unknown_card_error",
          sdkCode: e instanceof QoreSealError ? e.code : "unknown",
          sdkMessage: e instanceof Error ? e.message.slice(0, 200) : "",
        },
      );
    }
    if (!verified.x25519PublicKey) {
      throw new LiroError("RECIPIENT_UNVERIFIED", "verified card carries no X25519 key", {
        address,
        reason: "missing_x25519",
      });
    }
    const issuedMs = Date.parse(reg.card.issuedAt);
    if (Number.isNaN(issuedMs)) {
      throw new LiroError("RECIPIENT_UNVERIFIED", "card issuedAt is not a valid timestamp", {
        address,
        reason: "bad_issued_at",
      });
    }
    if (issuedMs > nowMs + CARD_CLOCK_SKEW_MS) {
      throw new LiroError("RECIPIENT_UNVERIFIED", "card issuedAt is in the future", {
        address,
        reason: "issued_in_future",
      });
    }
    if (nowMs - issuedMs > maxAge) {
      throw new LiroError("CARD_TOO_OLD", "recipient card is older than the allowed age", {
        address,
        issuedAt: reg.card.issuedAt,
      });
    }
    resolved.push({
      address,
      mlkemPublicKey: verified.mlkemPublicKey,
      x25519PublicKey: verified.x25519PublicKey,
      keyHash: memberKeyHash(verified.mlkemPublicKey, verified.x25519PublicKey),
    });
  }

  // 2. body
  const setDigest = memberSetDigest(resolved);
  const ctxHash = contextHash(context, uploader.address, setDigest);
  const dek = entropy.take(DEK_LENGTH);
  const nonce = entropy.take(BODY_NONCE_LENGTH);
  const bodyCiphertext = await gcmEncrypt(dek, nonce, ctxHash, plaintext);
  // A content-addressed uri: the ciphertext does not depend on the uri, so its hash is known before the manifest is built.
  const ciphertextHash = bodyHash(bodyCiphertext);
  const bodyUri = (params.bodyUri ?? "")
    .split(BODY_HASH_PLACEHOLDER)
    .join(Array.from(ciphertextHash, (b) => b.toString(16).padStart(2, "0")).join(""));
  if (!URI_RE.test(bodyUri))
    throw invalid("bodyUri is too long once {bodyHash} is filled in (max 2048)");

  // 3. one QoreSeal entry per recipient, KDF info bound to the transcript
  const members: ManifestMember[] = resolved.map((r) => {
    const transcript = wrapTranscript(ctxHash, r.address, r.keyHash);
    const args = {
      chainId: context.chainId,
      purpose: wrapPurpose(transcript),
      recipients: [{ mlkemPublicKey: r.mlkemPublicKey, x25519PublicKey: r.x25519PublicKey }],
      plaintext: dek,
      aad: transcript,
      mode: "hybrid" as const,
    };
    const entry = entropy.deterministic
      ? sealWithEntropy(args, entropy.take(ENTRY_ENTROPY))
      : qoreSeal(args);
    return { address: r.address, keyHash: r.keyHash, entry };
  });
  entropy.assertDrained();

  // 4. manifest + signature
  const manifest: Manifest = {
    version: MANIFEST_VERSION,
    ...context,
    uploader: uploader.address,
    memberSetDigest: setDigest,
    members,
    body: {
      nonce,
      hash: ciphertextHash,
      size: bodyCiphertext.length,
      uri: bodyUri,
    },
    keyCommitment: keyCommitment(dek),
    createdAt: BigInt(Math.floor(nowMs / 1000)),
  };
  if (manifest.createdAt < 0n || manifest.createdAt > MAX_U64) throw invalid("clock out of range");
  const signBytes = manifestSignBytes(manifest);
  const signature = mldsa87.sign(uploader.secretKey, signBytes);
  // The one signature is also the proof that the secret key belongs to the registered public key.
  if (!mldsa87.verify(upReg.mldsaPublicKey, signBytes, signature)) throw keyMismatch();
  return { envelope: { manifest, signature }, bodyCiphertext };
}

/**
 * Open a document. Check order is fixed; a wrong context never reaches QoreSeal:
 *  1. manifest.uploader === expected.expectedUploader (UPLOADER_MISMATCH)
 *  2. resolve expectedUploader's ML-DSA-87 key (UPLOADER_UNRESOLVED); verify signature (BAD_SIGNATURE)
 *  3. H(manifest) === expectedManifestHash, required (MANIFEST_NOT_ANCHORED)
 *  4. chainId/appId/purpose/docId vs expected (CONTEXT_MISMATCH); member-set digest vs the on-chain digest (SET_MISMATCH)
 *  5. epoch: < currentEpoch → EPOCH_STALE, > → EPOCH_MISMATCH
 *  6. find our entry (NOT_A_RECIPIENT); our keys vs recorded keyHash (KEY_MISMATCH)
 *  7. H(body ct) === signed hash (BODY_HASH_MISMATCH)
 *  8. QoreSeal.open(entry) (ENTRY_UNWRAP_FAILED); key commitment, constant time (COMMITMENT_FAILED)
 *  9. AES-256-GCM decrypt (BODY_DECRYPT_FAILED)
 */
export async function openDocument(params: OpenDocumentParams): Promise<OpenedDocument> {
  const { envelope, bodyCiphertext, expected, me, resolver } = params;
  const m = envelope?.manifest;
  if (!m || !(envelope.signature instanceof Uint8Array)) throw invalid("envelope is malformed");
  if (!(bodyCiphertext instanceof Uint8Array)) throw invalid("bodyCiphertext must be a Uint8Array");

  const maxBody = params.maxBodyBytes ?? FILE_LIMITS.bodyBytes;
  if (!Number.isFinite(maxBody) || maxBody < 0)
    throw invalid("maxBodyBytes must be a finite, non-negative number");
  if (bodyCiphertext.length > maxBody + GCM_TAG_BYTES) {
    throw new LiroError("BODY_TOO_LARGE", "body ciphertext is larger than the in-memory limit", {
      size: String(bodyCiphertext.length),
      limit: String(maxBody),
    });
  }

  assertQorAddress(expected?.expectedUploader, "expectedUploader");
  assertQorAddress(me?.address, "me.address");
  if (expected.members) for (const a of expected.members) assertQorAddress(a, "expected member");
  if (typeof expected.currentEpoch !== "bigint") throw invalid("currentEpoch must be a bigint");
  for (const f of ["docId", "expectedManifestHash", "expectedMemberSetDigest"] as const) {
    const v = expected[f];
    if (!(v instanceof Uint8Array) || v.length !== 32) {
      throw invalid(`expected.${f} is required (32 bytes, from the on-chain record)`);
    }
  }

  // 1–2. who signed, and is the signature valid under THEIR on-chain key
  if (m.uploader !== expected.expectedUploader) {
    throw new LiroError(
      "UPLOADER_MISMATCH",
      "manifest names a different uploader than the on-chain record",
      {
        expected: expected.expectedUploader,
        actual: m.uploader,
      },
    );
  }
  const up = await resolveEntry(resolver, expected.expectedUploader);
  if (!up?.mldsaPublicKey) {
    throw new LiroError(
      "UPLOADER_UNRESOLVED",
      "no ML-DSA-87 key registered for the expected uploader",
      {
        address: expected.expectedUploader,
      },
    );
  }
  let signBytes: Uint8Array;
  try {
    signBytes = manifestSignBytes(m);
  } catch (e) {
    throw new LiroError(
      "MALFORMED_MANIFEST",
      e instanceof Error ? e.message : "cannot encode manifest",
    );
  }
  if (!mldsa87.verify(up.mldsaPublicKey, signBytes, envelope.signature)) {
    throw new LiroError(
      "BAD_SIGNATURE",
      "ML-DSA-87 signature does not verify under the uploader's on-chain key",
    );
  }

  // 3. anchor
  if (!bytesEqual(manifestHash(m), expected.expectedManifestHash)) {
    throw new LiroError("MANIFEST_NOT_ANCHORED", "manifest hash differs from the on-chain record");
  }

  // 4. context + set (compared against what the CALLER expects, not against itself)
  for (const field of ["chainId", "appId", "purpose"] as const) {
    if (m[field] !== expected[field]) {
      throw new LiroError(
        "CONTEXT_MISMATCH",
        `manifest ${field} differs from the expected context`,
        {
          field,
          expected: expected[field],
          actual: m[field],
        },
      );
    }
  }
  if (!bytesEqual(m.docId, expected.docId)) {
    throw new LiroError("CONTEXT_MISMATCH", "manifest docId differs from the expected docId", {
      field: "docId",
    });
  }
  let recomputed: Uint8Array;
  try {
    recomputed = memberSetDigest(m.members);
  } catch {
    throw new LiroError("SET_MISMATCH", "member list has duplicate addresses");
  }
  if (!bytesEqual(recomputed, m.memberSetDigest)) {
    throw new LiroError("SET_MISMATCH", "member list does not match the signed member-set digest");
  }
  if (!bytesEqual(m.memberSetDigest, expected.expectedMemberSetDigest)) {
    throw new LiroError(
      "SET_MISMATCH",
      "manifest member-set digest differs from the on-chain record",
    );
  }
  if (expected.members) {
    const want = [...expected.members].sort(compareAddresses);
    const got = m.members.map((x) => x.address);
    if (want.length !== got.length || want.some((a, i) => a !== got[i])) {
      throw new LiroError(
        "SET_MISMATCH",
        "manifest member set differs from the expected member set",
      );
    }
  }

  // 5. epoch
  if (m.epoch < expected.currentEpoch) {
    throw new LiroError("EPOCH_STALE", "manifest is from an older epoch than the current one", {
      manifestEpoch: String(m.epoch),
      currentEpoch: String(expected.currentEpoch),
    });
  }
  if (m.epoch > expected.currentEpoch) {
    throw new LiroError("EPOCH_MISMATCH", "manifest is from an epoch the chain has not reached", {
      manifestEpoch: String(m.epoch),
      currentEpoch: String(expected.currentEpoch),
    });
  }

  // 6. our entry and our keys
  const mine = m.members.find((x) => x.address === me.address);
  if (!mine)
    throw new LiroError("NOT_A_RECIPIENT", "this address is not in the signed member list", {
      address: me.address,
    });
  const keys = deriveOwnKeys(me.keys, mine.keyHash);

  // 7. body integrity before any key use
  if (bodyCiphertext.length !== m.body.size || !bytesEqual(bodyHash(bodyCiphertext), m.body.hash)) {
    throw new LiroError("BODY_HASH_MISMATCH", "body ciphertext does not match the signed hash");
  }

  // 8. unwrap + key commitment
  const ctxHash = contextHash(m, m.uploader, m.memberSetDigest);
  const transcript = wrapTranscript(ctxHash, mine.address, mine.keyHash);
  let dek: Uint8Array;
  try {
    dek = qoreOpen({
      chainId: m.chainId,
      purpose: wrapPurpose(transcript),
      envelope: mine.entry,
      keys,
      aad: transcript,
    });
  } catch (e) {
    // Only QoreSeal's own failure means "this entry does not unwrap". Anything else is a bug or a broken
    // environment, and must not be reported as a forged file.
    if (!(e instanceof QoreSealError)) {
      throw new LiroError("INTERNAL_ERROR", "unexpected error while unwrapping our entry", {
        stage: "unwrap",
        cause: e instanceof Error ? e.name : "unknown",
      });
    }
    throw new LiroError(
      "ENTRY_UNWRAP_FAILED",
      "QoreSeal could not unwrap our entry although the signed context checked out",
      { cause: e.code },
    );
  }
  if (dek.length !== DEK_LENGTH || !ctEqual(keyCommitment(dek), m.keyCommitment)) {
    throw new LiroError(
      "COMMITMENT_FAILED",
      "unwrapped key does not match the signed key commitment",
    );
  }

  // 9. body
  let plaintext: Uint8Array;
  try {
    plaintext = await gcmDecrypt(dek, m.body.nonce, ctxHash, bodyCiphertext);
  } catch {
    throw new LiroError("BODY_DECRYPT_FAILED", "body failed AES-256-GCM authentication");
  }
  return {
    plaintext,
    context: {
      chainId: m.chainId,
      appId: m.appId,
      purpose: m.purpose,
      docId: m.docId,
      epoch: m.epoch,
    },
    uploader: m.uploader,
    members: m.members.map((x) => x.address),
  };
}

/**
 * Seed-format enforcement: the ONLY key material used is what `sealKeysFromSeed(seed)` derives (the ML-KEM (d,z) seed
 * path). Caller-supplied expanded keys are never used; if their public halves disagree with the derivation we refuse,
 * and the derived keys must hash to the keyHash the signed manifest recorded for us.
 */
function deriveOwnKeys(
  supplied: OpenDocumentParams["me"]["keys"],
  recordedKeyHash: Uint8Array,
): ReturnType<typeof sealKeysFromSeed> {
  const bad = (why: string) => new LiroError("KEY_MISMATCH", why);
  if (!(supplied?.seed instanceof Uint8Array) || supplied.seed.length !== SEED_LENGTH) {
    throw bad("keys must be seed-derived (32-byte seed required)");
  }
  const derived = sealKeysFromSeed(supplied.seed);
  if (
    !ctEqual(derived.mlkemPublicKey, supplied.mlkemPublicKey) ||
    !ctEqual(derived.x25519PublicKey, supplied.x25519PublicKey) ||
    !ctEqual(derived.mlkemSecretKey, supplied.mlkemSecretKey) ||
    !ctEqual(derived.x25519SecretKey, supplied.x25519SecretKey)
  ) {
    throw bad("supplied keys differ from the keys derived from their own seed");
  }
  if (!ctEqual(memberKeyHash(derived.mlkemPublicKey, derived.x25519PublicKey), recordedKeyHash)) {
    throw bad("our keys do not match the key hash recorded in the signed manifest");
  }
  return derived;
}
