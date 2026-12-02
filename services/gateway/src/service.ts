// Gateway logic, independent of HTTP. Everything here handles ciphertext metadata and capability hashes only.
import { createHash } from "node:crypto";
import type { ClientId, Clock } from "@liro/service-kit";
import {
  ApiError,
  BLOB_ID_RE,
  hashToken,
  type Metrics,
  notFound,
  nullMetrics,
  randomBytesB64u,
  randomId,
  safeEqual,
} from "@liro/service-kit";
import type { AbuseGuard } from "./abuse.js";
import type {
  CompleteRequest,
  CompleteResponse,
  ConfigResponse,
  InitBlobResponse,
  InitUploadRequest,
  InitUploadResponse,
  MetaResponse,
  PartsResponse,
  PatchRequest,
  PresignedRequest,
  TokenRequest,
  TokenResponse,
  UploadStatusResponse,
} from "./api.js";
import type { Config } from "./config.js";
import { type AccessPolicy, type RoomPolicy, verifierOnly } from "./policy.js";
import { type BlobStorage, keyFor, normEtag } from "./storage/types.js";
import type { BlobRole, BlobRow, GatewayStore, UploadRow, VerifierRow } from "./store.js";
import type { VoucherGate } from "./voucher-gate.js";

const DAY = 86_400;
const FIRST_PART_URLS = 16;
const MAX_BLOBS_PER_UPLOAD = 16;
/** A fixed value for the dummy comparison on unknown ids, so unknown and wrong-token answers share a code path. */
const DUMMY_HASH = "0".repeat(64);
/** Longest life of an object per lifecycle class, counted from creation (the backstop deletes it afterwards). */
const MAX_LIFE_DAYS = { drop: 30, room: 365 } as const;

export type Log = (event: string, fields?: Record<string, string | number>) => void;

export interface ServiceDeps {
  store: GatewayStore;
  storage: BlobStorage;
  clock: Clock;
  config: Config;
  policy?: AccessPolicy;
  roomPolicy?: RoomPolicy;
  /** Checks a room-signed voucher; without it an upload that names one is refused. */
  voucherGate?: VoucherGate;
  /** Admission control for anonymous uploads (PoW, quotas, pools). Absent in unit tests that do not need it. */
  guard?: AbuseGuard;
  metrics?: Metrics;
  /** `isPaddedSize(role, size)` from the envelope package once it exists. Required when ENFORCE_PADDED_SIZES=true. */
  sizePolicy?: (role: BlobRole, size: number) => boolean;
  log?: Log;
}

/** Power-of-two bucket of a size, for logs: exact sizes are a fingerprint (review R-14). */
export const sizeClass = (n: number): string => `2^${Math.ceil(Math.log2(Math.max(1, n)))}`;

export class GatewayService {
  private readonly store: GatewayStore;
  private readonly storage: BlobStorage;
  private readonly clock: Clock;
  private readonly cfg: Config;
  private readonly policy: AccessPolicy;
  private readonly roomPolicy: RoomPolicy | undefined;
  private readonly voucherGate: VoucherGate | undefined;
  private readonly sizePolicy: ((role: BlobRole, size: number) => boolean) | undefined;
  private readonly log: Log;
  private readonly guard: AbuseGuard | undefined;
  private readonly metrics: Metrics;
  private verifyRunning = false;
  private verifyActive = 0;
  private readonly verifyWaiters: (() => void)[] = [];

  constructor(d: ServiceDeps) {
    this.store = d.store;
    this.storage = d.storage;
    this.clock = d.clock;
    this.cfg = d.config;
    this.policy = d.policy ?? verifierOnly;
    this.roomPolicy = d.roomPolicy;
    this.voucherGate = d.voucherGate;
    this.sizePolicy = d.sizePolicy;
    this.log = d.log ?? (() => {});
    this.guard = d.guard;
    this.metrics = d.metrics ?? nullMetrics;
    if (d.config.limits.enforcePaddedSizes && !d.sizePolicy) {
      throw new Error(
        "ENFORCE_PADDED_SIZES=true needs a sizePolicy (isPaddedSize from the envelope package)",
      );
    }
  }

  // ---- config ---------------------------------------------------------------------------------------------------

  publicConfig(storageOrigins: string[]): ConfigResponse {
    const l = this.cfg.limits;
    return {
      maxBlobBytes: l.maxBlobBytes,
      partSize: l.partSize,
      ttlDays: l.ttlDays.drop,
      defaultTtlDays: l.defaultTtlDays,
      downloadSessionTtl: l.downloadSessionTtl,
      storageOrigins,
      powRequired: this.guard?.powEnabled ?? false,
      enforcePaddedSizes: l.enforcePaddedSizes,
    };
  }

  // ---- auth helpers ---------------------------------------------------------------------------------------------

  private async authUpload(uploadId: string, cap: string): Promise<UploadRow> {
    const h = hashToken(cap);
    const up = BLOB_ID_RE.test(uploadId) ? await this.store.getUpload(uploadId) : undefined;
    // one comparison on every path, so unknown and wrong-capability answers look the same
    const ok = safeEqual(up?.capHash ?? DUMMY_HASH, h ?? "f".repeat(64));
    if (!up || !ok || h === null) throw notFound();
    if (up.state === "aborted" || up.state === "expired")
      throw new ApiError("GONE", "upload is no longer available");
    return up;
  }

  private async authBlobOwner(blobId: string, token: string): Promise<BlobRow> {
    const h = hashToken(token);
    const blob = BLOB_ID_RE.test(blobId) ? await this.store.getBlob(blobId) : undefined;
    const ok = safeEqual(blob?.deleteHash ?? DUMMY_HASH, h ?? "f".repeat(64));
    if (!blob || !ok || h === null) throw notFound();
    return blob;
  }

  // ---- uploads --------------------------------------------------------------------------------------------------

  async initUpload(
    req: InitUploadRequest,
    ctx: { client?: ClientId } = {},
  ): Promise<InitUploadResponse> {
    const l = this.cfg.limits;
    if (req.blobs.length > MAX_BLOBS_PER_UPLOAD)
      throw new ApiError("BAD_REQUEST", "too many blobs");
    if (req.blobs.reduce((a, b) => a + b.size, 0) > l.maxUploadBytes) {
      throw new ApiError("TOO_LARGE", "the upload is larger than the maximum");
    }
    // a voucher is looked at first: whether it is good decides which lifetimes are allowed (nothing is counted yet)
    let checked: Awaited<ReturnType<VoucherGate["inspect"]>> | undefined;
    if (req.voucher !== undefined) {
      if (!this.voucherGate)
        throw new ApiError("BAD_REQUEST", "this gateway does not take vouchers");
      if (req.roomId === undefined) throw new ApiError("BAD_REQUEST", "a voucher needs the roomId");
      checked = await this.voucherGate.inspect(req.voucher, req.roomId);
    }
    for (const b of req.blobs) {
      if (b.size > l.maxBlobBytes)
        throw new ApiError("TOO_LARGE", "blob is larger than the maximum");
      if (l.enforcePaddedSizes && !this.sizePolicy?.(b.role, b.size)) {
        throw new ApiError("SIZE_NOT_PADDED", "size is not a valid padded size");
      }
      const ttl = b.ttlDays ?? l.defaultTtlDays;
      const allowed = checked?.longClass ? [...l.ttlDays.drop, ...l.ttlDays.room] : l.ttlDays.drop;
      if (!allowed.includes(ttl)) {
        throw new ApiError("BAD_REQUEST", `ttlDays must be one of ${allowed.join(", ")}`);
      }
      const vs = b.fetchVerifiers ?? [];
      if (vs.length > l.maxVerifiersPerBlob)
        throw new ApiError("BAD_REQUEST", "too many fetch verifiers");
      if (new Set(vs.map((v) => `${v.kind}/${v.id}`)).size !== vs.length)
        throw new ApiError("BAD_REQUEST", "duplicate verifier");
    }

    // Admission control (proof of work, quotas, capacity) before anything is created. The reservation covers the gap
    // until the upload row is committed, so parallel requests cannot all slip under a limit.
    const total = req.blobs.reduce((a, b) => a + b.size, 0);
    // A voucher the room signed pays for the upload (counted in bytes, per voucher and per issuer's day) instead of the anonymous quotas.
    if (checked) await (this.voucherGate as VoucherGate).charge(checked, total);
    const reservation =
      this.guard && ctx.client
        ? await this.guard.admitUpload(ctx.client, total, req.pow, {
            voucher: req.voucher !== undefined,
          })
        : null;
    try {
      return await this.createUpload(req, ctx, checked?.longClass === true);
    } finally {
      reservation?.release();
    }
  }

  private async createUpload(
    req: InitUploadRequest,
    ctx: { client?: ClientId },
    longClass: boolean,
  ): Promise<InitUploadResponse> {
    const l = this.cfg.limits;
    const now = this.clock.now();
    // what a voucher pays for lives in the long storage class
    const cls: "drop" | "room" = longClass ? "room" : "drop";
    const uploadId = randomId();
    const uploadCap = randomBytesB64u(32);
    const upload: UploadRow = {
      id: uploadId,
      capHash: hashToken(uploadCap) as string,
      state: "open",
      createdAt: now,
      expiresAt: now + l.uploadSessionTtl,
      roomId: req.roomId ?? null,
      ipKey: this.guard && ctx.client ? this.guard.tag(ctx.client) : null,
    };

    const rows: BlobRow[] = [];
    const verifiers: VerifierRow[] = [];
    const created: { key: string; uid: string }[] = [];
    const responses: InitBlobResponse[] = [];
    try {
      for (const b of req.blobs) {
        const blobId = randomId();
        const key = keyFor(blobId);
        const mode = b.size <= l.partSize ? "single" : "multipart";
        const partCount = mode === "single" ? 1 : Math.ceil(b.size / l.partSize);
        if (partCount > l.maxParts) throw new ApiError("TOO_LARGE", "too many parts");
        let providerUploadId: string | null = null;
        if (mode === "multipart") {
          providerUploadId = (
            await this.storage.createMultipart(key, { size: b.size, blobClass: cls })
          ).providerUploadId;
          created.push({ key, uid: providerUploadId });
        }
        const ttlDays = b.ttlDays ?? l.defaultTtlDays;
        rows.push({
          blobId,
          uploadId,
          role: b.role,
          size: b.size,
          sha256: b.sha256 ?? null,
          storageKey: key,
          providerUploadId,
          state: "pending",
          mode,
          partSize: l.partSize,
          partCount,
          createdAt: now,
          expiresAt: null,
          ttlDays,
          blobClass: cls,
          downloadLimit: b.downloadLimit ?? null,
          downloadsUsed: 0,
          deleteHash: b.deleteVerifier,
          watchHash: b.watchVerifier ?? null,
          purgeAt: null,
          reminded: false,
        });
        for (const v of b.fetchVerifiers ?? [])
          verifiers.push({ blobId, kind: v.kind, id: v.id, hash: v.h });

        const urls: PresignedRequest[] = [];
        if (mode === "single") {
          urls.push(
            await this.storage.presignPut(key, {
              size: b.size,
              ttlSeconds: l.singlePutTtl,
              blobClass: cls,
            }),
          );
        } else {
          for (let n = 1; n <= Math.min(partCount, FIRST_PART_URLS); n++) {
            urls.push(await this.presignOne(rows[rows.length - 1] as BlobRow, n));
          }
        }
        responses.push({
          blobId,
          role: b.role,
          mode,
          partSize: l.partSize,
          partCount,
          partUrls: urls,
        });
      }
      await this.store.createUpload(upload, rows, verifiers);
    } catch (e) {
      for (const c of created) await this.storage.abortMultipart(c.key, c.uid).catch(() => {});
      throw e instanceof ApiError ? e : new ApiError("UNAVAILABLE", "storage is unavailable");
    }
    this.metrics.inc("liro_gateway_uploads_started_total");
    this.log("upload_init", {
      blobs: rows.length,
      sizeClass: sizeClass(rows.reduce((a, r) => a + r.size, 0)),
    });
    return { uploadId, uploadCap, expiresAt: upload.expiresAt, blobs: responses };
  }

  private partSizeOf(b: BlobRow, n: number): number {
    return n < b.partCount ? b.partSize : b.size - (b.partCount - 1) * b.partSize;
  }

  private presignOne(b: BlobRow, n: number): Promise<PresignedRequest> {
    const l = this.cfg.limits;
    if (b.mode === "single")
      return this.storage.presignPut(b.storageKey, {
        size: b.size,
        ttlSeconds: l.singlePutTtl,
        blobClass: b.blobClass,
      });
    return this.storage.presignPart(b.storageKey, b.providerUploadId as string, n, {
      size: this.partSizeOf(b, n),
      ttlSeconds: l.partUrlTtl,
    });
  }

  async uploadStatus(uploadId: string, cap: string): Promise<UploadStatusResponse> {
    const up = await this.authUpload(uploadId, cap);
    const blobs = await this.store.getBlobsByUpload(uploadId);
    const out: UploadStatusResponse["blobs"] = [];
    for (const b of blobs) {
      let parts: { partNumber: number; size: number; etag: string }[] = [];
      let uploaded = b.state !== "pending";
      if (b.state === "pending") {
        if (b.mode === "multipart") {
          parts = await this.storage.listParts(b.storageKey, b.providerUploadId as string);
        } else {
          uploaded = (await this.storage.head(b.storageKey)) !== null;
        }
      }
      out.push({
        blobId: b.blobId,
        state: b.state,
        mode: b.mode,
        partSize: b.partSize,
        partCount: b.partCount,
        parts,
        uploaded,
      });
    }
    return { state: up.state, expiresAt: up.expiresAt, blobs: out };
  }

  async presignParts(
    uploadId: string,
    cap: string,
    blobId: string,
    partNumbers: number[],
  ): Promise<PartsResponse> {
    await this.authUpload(uploadId, cap);
    const b = BLOB_ID_RE.test(blobId) ? await this.store.getBlob(blobId) : undefined;
    if (!b || b.uploadId !== uploadId) throw notFound();
    if (b.state !== "pending") throw new ApiError("CONFLICT", "blob is no longer accepting parts");
    for (const n of partNumbers)
      if (n > b.partCount) throw new ApiError("BAD_REQUEST", "part number out of range");
    return { partUrls: await Promise.all(partNumbers.map((n) => this.presignOne(b, n))) };
  }

  async cancelUpload(uploadId: string, cap: string): Promise<void> {
    const up = await this.authUpload(uploadId, cap);
    if (up.state !== "open") throw new ApiError("CONFLICT", "upload is already completed");
    await this.abortUpload(up, "aborted");
  }

  private async abortUpload(up: UploadRow, state: "aborted" | "expired"): Promise<void> {
    const now = this.clock.now();
    for (const b of await this.store.getBlobsByUpload(up.id)) {
      if (b.state === "deleted" || b.state === "expired" || b.state === "expiring") continue;
      if (b.mode === "multipart" && b.providerUploadId)
        await this.storage.abortMultipart(b.storageKey, b.providerUploadId).catch(() => {});
      await this.storage.delete(b.storageKey);
      await this.store.updateBlob(b.blobId, {
        state: "deleted",
        purgeAt: now + this.cfg.limits.tombstoneRetention,
      });
    }
    await this.store.setUploadState(up.id, state);
  }

  async completeUpload(
    uploadId: string,
    cap: string,
    req: CompleteRequest,
  ): Promise<{ status: 200 | 202; body: CompleteResponse }> {
    const up = await this.authUpload(uploadId, cap);
    const blobs = await this.store.getBlobsByUpload(uploadId);
    const listed = new Set(req.blobs.map((b) => b.blobId));
    if (listed.size !== blobs.length || !blobs.every((b) => listed.has(b.blobId))) {
      throw new ApiError("UPLOAD_INCOMPLETE", "list every blob of the upload");
    }
    const toFinish = blobs.filter((b) => b.state === "pending");

    // Pass 1, read-only: is everything there? An incomplete upload stays open so the client can continue.
    const plans = new Map<
      string,
      { exists: boolean; parts: { partNumber: number; etag: string }[] }
    >();
    for (const b of toFinish) {
      if ((await this.storage.head(b.storageKey)) !== null) {
        plans.set(b.blobId, { exists: true, parts: [] });
        continue;
      }
      if (b.mode === "single")
        throw new ApiError("UPLOAD_INCOMPLETE", "blob has not been uploaded");
      const claimed = req.blobs.find((x) => x.blobId === b.blobId)?.parts;
      try {
        const have = await this.storage.listParts(b.storageKey, b.providerUploadId as string);
        const byN = new Map(have.map((p) => [p.partNumber, p]));
        for (let n = 1; n <= b.partCount; n++) {
          const p = byN.get(n);
          if (!p || p.size !== this.partSizeOf(b, n))
            throw new ApiError("UPLOAD_INCOMPLETE", `part ${n} is missing or has the wrong size`);
        }
        for (const c of claimed ?? []) {
          if (byN.get(c.partNumber)?.etag !== normEtag(c.etag))
            throw new ApiError("UPLOAD_INCOMPLETE", `part ${c.partNumber} does not match`);
        }
        plans.set(b.blobId, {
          exists: false,
          parts: have.map((p) => ({ partNumber: p.partNumber, etag: p.etag })),
        });
      } catch (e) {
        if (!(await this.finishedMeanwhile(b))) throw e;
        plans.set(b.blobId, { exists: true, parts: [] });
      }
    }

    // Pass 2: finish the storage objects, check sizes, then hashes. Any mismatch voids the whole upload.
    const now = this.clock.now();
    let verifying = false;
    const queued = new Set<string>(); // the blobs this call hands to the background verifier: its answer says so
    try {
      for (const b of toFinish) {
        const plan = plans.get(b.blobId) as {
          exists: boolean;
          parts: { partNumber: number; etag: string }[];
        };
        if (!plan.exists) {
          try {
            await this.storage.completeMultipart(
              b.storageKey,
              b.providerUploadId as string,
              plan.parts,
            );
          } catch (e) {
            if (!(await this.finishedMeanwhile(b))) throw e;
          }
        }
        const head = await this.storage.head(b.storageKey);
        if (!head || head.size !== b.size)
          throw new ApiError("HASH_MISMATCH", "stored size differs from the declared size");
        const l = this.cfg.limits;
        if (b.sha256 && l.verifyOnComplete) {
          if (b.size > l.verifySyncMaxBytes) {
            await this.store.updateBlob(b.blobId, { state: "verifying" });
            verifying = true;
            queued.add(b.blobId);
            continue;
          }
          await this.verifySha256(b);
        }
        await this.store.updateBlob(b.blobId, { state: "ready", expiresAt: now + b.ttlDays * DAY });
        this.metrics.inc("liro_gateway_blobs_completed_total");
      }
    } catch (e) {
      if (e instanceof ApiError && e.code === "HASH_MISMATCH")
        await this.abortUpload(up, "aborted");
      throw e;
    }
    await this.store.setUploadState(uploadId, "completed");
    // read before the verifier starts: on a database with real latency it can finish before a later read
    const after = await this.store.getBlobsByUpload(uploadId);
    if (verifying) void this.runVerifier();
    return {
      status: verifying ? 202 : 200,
      body: {
        blobs: after.map((b) => ({
          blobId: b.blobId,
          state:
            queued.has(b.blobId) || b.state === "verifying"
              ? ("verifying" as const)
              : ("ready" as const),
          size: b.size,
          expiresAt: b.expiresAt ?? now + b.ttlDays * DAY,
        })),
      },
    };
  }

  /**
   * Another `complete` of the same upload (a double click, a retry that lands on a second instance) may finish the object
   * while this one is working: the store then no longer knows the multipart upload. The object being there with the
   * declared size means the work is done; the size and hash checks that follow still apply to it.
   */
  private async finishedMeanwhile(b: BlobRow): Promise<boolean> {
    const head = await this.storage.head(b.storageKey);
    return head !== null && head.size === b.size;
  }

  /** Streams the stored object once and compares SHA-256. A mismatch deletes it. */
  private async verifySha256(b: BlobRow): Promise<void> {
    // At most `verifyConcurrency` whole-object hashes at once, so parallel completes cannot exhaust CPU and egress.
    if (this.verifyActive >= this.cfg.limits.verifyConcurrency) {
      await new Promise<void>((resolve) => this.verifyWaiters.push(resolve));
    } else {
      this.verifyActive++;
    }
    try {
      await this.hashObject(b);
    } finally {
      const next = this.verifyWaiters.shift();
      if (next) next();
      else this.verifyActive--;
    }
  }

  private async hashObject(b: BlobRow): Promise<void> {
    const h = createHash("sha256");
    const reader = (await this.storage.read(b.storageKey)).getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      h.update(value);
    }
    if (!safeEqual(h.digest("hex"), b.sha256 as string)) {
      throw new ApiError("HASH_MISMATCH", "blob does not match the declared sha256");
    }
  }

  /** One background verifier at a time; safe to call repeatedly and after a restart. */
  async runVerifier(): Promise<void> {
    if (this.verifyRunning) return;
    this.verifyRunning = true;
    try {
      for (;;) {
        const next = (await this.store.blobsInState("verifying", 1))[0];
        if (!next) return;
        try {
          await this.verifySha256(next);
          const now = this.clock.now();
          await this.store.updateBlob(next.blobId, {
            state: "ready",
            expiresAt: now + next.ttlDays * DAY,
          });
        } catch (e) {
          if (e instanceof ApiError && e.code === "HASH_MISMATCH") {
            this.log("verify_mismatch");
            const up = await this.store.getUpload(next.uploadId);
            if (up) await this.abortUpload(up, "aborted");
            else
              await this.store.updateBlob(next.blobId, {
                state: "deleted",
                purgeAt: this.clock.now() + this.cfg.limits.tombstoneRetention,
              });
          } else {
            this.log("verify_error");
            return; // storage trouble: leave it `verifying`, the sweeper retries
          }
        }
      }
    } finally {
      this.verifyRunning = false;
    }
  }

  // ---- downloads ------------------------------------------------------------------------------------------------

  async mintToken(blobId: string, req: TokenRequest): Promise<TokenResponse> {
    const h = hashToken(req.token);
    const blob = BLOB_ID_RE.test(blobId) ? await this.store.getBlob(blobId) : undefined;
    const verifiers = blob ? await this.store.getVerifiers(blobId, req.kind) : [];
    let match = false;
    for (const v of verifiers) if (safeEqual(v.hash, h ?? "f".repeat(64))) match = true; // no early exit
    if (!blob) safeEqual(DUMMY_HASH, h ?? "f".repeat(64));
    if (!blob || !match || h === null) throw notFound();

    if (
      blob.state === "withdrawn" ||
      blob.state === "deleted" ||
      blob.state === "expired" ||
      blob.state === "expiring"
    ) {
      throw new ApiError("GONE", "this file has expired or was withdrawn");
    }
    const now = this.clock.now();
    if (blob.state !== "ready") throw new ApiError("CONFLICT", "the file is not ready yet");
    if (blob.expiresAt !== null && blob.expiresAt <= now)
      throw new ApiError("GONE", "this file has expired or was withdrawn");

    // the fetch token, as bytes: what the token itself commits to (a link's leaf) can be recomputed from it
    // a re-sign inside a live session opens nothing new: it does not need a new receipt (the chain checks still run)
    const sessionLive =
      req.session !== undefined && (await this.store.hasLiveSession(blobId, h, req.session, now));
    const verdict = await this.policy.check({
      blob,
      kind: req.kind,
      proof: req.proof,
      receiptBundle: req.receiptBundle,
      token: new Uint8Array(Buffer.from(req.token, "base64url")),
      sessionLive,
    });

    const mint = await this.store.mintDownload({
      blobId,
      verifierHash: h,
      session: req.session,
      newSession: randomId(),
      now,
      sessionTtl: this.cfg.limits.downloadSessionTtl,
    });
    if (!mint.ok)
      throw new ApiError("DOWNLOAD_LIMIT_REACHED", "the download limit has been reached");
    // a receipt that passed is passed on only for a download that was really minted
    if (mint.counted) verdict?.afterMint?.();
    if (mint.counted) {
      this.metrics.inc("liro_gateway_downloads_total");
      await this.emit("download", blobId, now);
    }
    const url = await this.storage.presignGet(blob.storageKey, {
      ttlSeconds: this.cfg.limits.getUrlTtl,
    });
    return {
      url,
      expiresAt: url.expiresAt,
      blobExpiresAt: blob.expiresAt,
      session: mint.session,
      sessionExpiresAt: mint.sessionExpiresAt,
      remainingDownloads: mint.remaining,
    };
  }

  /** Public, and identical for unknown, expired, withdrawn and deleted ids (review R-8). */
  async meta(blobId: string): Promise<MetaResponse> {
    const b = BLOB_ID_RE.test(blobId) ? await this.store.getBlob(blobId) : undefined;
    if (!b || b.state !== "ready" || (b.expiresAt !== null && b.expiresAt <= this.clock.now()))
      throw notFound();
    return { sizePadded: b.size };
  }

  // ---- owner actions --------------------------------------------------------------------------------------------

  async deleteBlob(blobId: string, deleteToken: string): Promise<void> {
    const b = await this.authBlobOwner(blobId, deleteToken);
    if (b.state === "deleted" || b.state === "expired" || b.state === "expiring") return; // idempotent
    if (b.mode === "multipart" && b.providerUploadId && b.state === "pending") {
      await this.storage.abortMultipart(b.storageKey, b.providerUploadId).catch(() => {});
    }
    await this.storage.delete(b.storageKey);
    const now = this.clock.now();
    await this.store.updateBlob(blobId, {
      state: "deleted",
      purgeAt: now + this.cfg.limits.tombstoneRetention,
    });
    await this.emit("deleted", blobId, now);
  }

  async patchBlob(blobId: string, deleteToken: string, patch: PatchRequest): Promise<void> {
    const b = await this.authBlobOwner(blobId, deleteToken);
    if (b.state !== "ready" && b.state !== "withdrawn")
      throw new ApiError("CONFLICT", "blob cannot be changed in this state");
    const now = this.clock.now();
    const update: Partial<BlobRow> = {};

    if (patch.ttlDays !== undefined) {
      const l = this.cfg.limits.ttlDays;
      const inClass = (c: "drop" | "room") => l[c].includes(patch.ttlDays as number);
      if (!inClass("drop") && !inClass("room"))
        throw new ApiError("BAD_REQUEST", "ttlDays is not an allowed value");
      let cls = b.blobClass;
      const newExpiry = now + patch.ttlDays * DAY;
      // The lifecycle backstop expires objects counted from creation, so an extension must stay inside the class's window.
      if (
        newExpiry > b.createdAt + MAX_LIFE_DAYS[cls] * DAY ||
        (cls === "drop" && !inClass("drop"))
      ) {
        if (cls === "room" || !(await this.roomPolicy?.allowPromotion(b))) {
          throw new ApiError("FORBIDDEN", "a longer lifetime needs a room");
        }
        // Refuse before touching the object: a rejected PATCH must not leave it with the long-lived tag.
        if (newExpiry > b.createdAt + MAX_LIFE_DAYS.room * DAY)
          throw new ApiError("BAD_REQUEST", "lifetime exceeds the room maximum");
        // Tag first, database second: a crash between the two keeps data longer, never shorter.
        await this.storage.retag(b.storageKey, "room");
        cls = "room";
        update.blobClass = "room";
      }
      update.ttlDays = patch.ttlDays;
      update.expiresAt = newExpiry;
      update.reminded = false;
    }
    if (patch.downloadLimit !== undefined) update.downloadLimit = patch.downloadLimit;
    if (patch.withdraw) {
      update.state = "withdrawn";
      update.takedown = null; // the owner's stop is theirs: lifting a takedown must not undo it
    }
    // Only while the blob is still in a state we may change: the sweeper may have claimed it in the meantime.
    if (!(await this.store.updateBlobIf(blobId, ["ready", "withdrawn"], update))) {
      throw new ApiError("CONFLICT", "blob changed or expired while updating");
    }
  }

  // ---- background work ------------------------------------------------------------------------------------------

  /** One pass of the sweeper. Object deletion comes first and is idempotent, so a crash can only cause a retry. */
  async sweep(): Promise<{
    expired: number;
    reminders: number;
    abortedUploads: number;
    purged: number;
  }> {
    const now = this.clock.now();
    const l = this.cfg.limits;
    let expired = 0;
    for (const b of await this.store.dueExpired(now, 500)) {
      // Claim first (compare-and-set), so a PATCH that extended this blob after the batch was listed wins, and only a
      // claimed row loses its object. A row already `expiring` is a leftover from a crash and is finished here.
      if (b.state !== "expiring" && !(await this.store.claimExpired(b.blobId, now))) continue;
      try {
        await this.storage.delete(b.storageKey);
      } catch {
        this.log("sweep_delete_failed");
        continue; // stays `expiring`, retried on the next pass
      }
      await this.store.updateBlob(b.blobId, {
        state: "expired",
        purgeAt: now + l.tombstoneRetention,
      });
      await this.emit("expired", b.blobId, now);
      this.metrics.inc("liro_gateway_blobs_expired_total");
      expired++;
    }
    let reminders = 0;
    for (const b of await this.store.dueReminders(now, l.reminderLead, 500)) {
      await this.emit("expiring", b.blobId, now);
      await this.store.updateBlob(b.blobId, { reminded: true });
      reminders++;
    }
    let abortedUploads = 0;
    for (const u of await this.store.expiredUploads(now, 200)) {
      await this.abortUpload(u, "expired");
      abortedUploads++;
    }
    const purged = await this.store.purge(now);
    void this.runVerifier();
    return { expired, reminders, abortedUploads, purged };
  }

  /** Events exist only to be delivered to the relay; with no relay configured nothing is recorded. */
  private async emit(
    kind: "download" | "expiring" | "expired" | "deleted",
    blobId: string,
    at: number,
  ): Promise<void> {
    if (this.cfg.relayWebhook) await this.store.addEvent(kind, blobId, at);
  }

  async readiness(): Promise<void> {
    await this.store.totalReadyBytes();
  }
}
