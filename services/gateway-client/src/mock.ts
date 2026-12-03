// An in-memory gateway that follows SPEC-SERVICES §2 closely enough to build and test the Send and download flows
// before the service is deployed: multipart parts that must be exactly partSize, ETags, resume from the stored
// parts, verifiers matched by SHA-256 of the token, download sessions that count once, limits, withdraw, delete,
// expiry with an injectable clock, and failure injection. It is a test double: it keeps bytes in memory and checks
// nothing a real service would not check.
import type {
  CompleteRequest,
  CompleteResponse,
  ConfigResponse,
  InitUploadRequest,
  InitUploadResponse,
  MetaResponse,
  PartsResponse,
  PatchRequest,
  PowChallengeResponse,
  PresignedRequest,
  RegisterDocRequest,
  RegisterDocResponse,
  ResolveDocResponse,
  TokenRequest,
  TokenResponse,
  UploadStatusResponse,
} from "@liro/gateway/api";
import { type GatewayClient, GatewayError } from "./client.js";
import { checkPow } from "./pow.js";
import { fromB64url, toHex, verifierOf } from "./tokens.js";

type Verifier = { kind: string; id: string; h: string };
interface MockBlob {
  blobId: string;
  uploadId: string;
  role: string;
  size: number;
  sha256?: string;
  mode: "single" | "multipart";
  partSize: number;
  partCount: number;
  parts: Map<number, { bytes: Uint8Array; etag: string }>;
  state: "pending" | "verifying" | "ready" | "withdrawn" | "deleted" | "expired";
  ttlDays: number;
  expiresAt: number | null;
  downloadLimit: number | null;
  downloadsUsed: number;
  verifiers: Verifier[];
  deleteVerifier: string;
  sessions: Map<string, { verifier: string; expiresAt: number }>;
}
interface MockUpload {
  id: string;
  cap: string;
  state: "open" | "completed" | "aborted" | "expired";
  expiresAt: number;
  blobs: string[];
}

export interface MockOptions {
  /** Unix seconds; tests move it to expire things. */
  now?: () => number;
  config?: Partial<ConfigResponse>;
  /** Blobs above this many bytes are `verifying` after complete until `settle()` (the service does that above 256 MiB). */
  verifyAbove?: number;
  /** Called before every API call and storage call: add latency, record the order, or throw. */
  hook?: (op: string) => Promise<void> | void;
}

const sha256Hex = async (b: Uint8Array) => verifierOf(b);
const rand = (n: number) => toHex(crypto.getRandomValues(new Uint8Array(n)));
const err = (code: string, status: number, message = code) =>
  new GatewayError(code, message, status);

interface MockDoc {
  epoch: number;
  manifestHash: string;
  roomId: string;
  uploadId: string;
  envelopeBlob: string;
  rosterBlob: string | null;
  bodyBlob: string;
  sidecars: string[];
  sizePadded: number;
  anchored: boolean;
  createdAt: number;
}

export type MockGateway = GatewayClient & {
  state: { blobs: Map<string, MockBlob> };
  settle(): void;
  /** Test control: the chain now anchors (docId, epoch, manifestHash); the matching candidate becomes anchored. */
  anchor(docId: string, epoch: number, manifestHash: string): void;
};

export function mockGateway(opts: MockOptions = {}): MockGateway {
  const now = opts.now ?? (() => Math.floor(Date.now() / 1000));
  const cfg: ConfigResponse = {
    maxBlobBytes: 5 * 1024 ** 3,
    partSize: 16 * 1024 * 1024,
    ttlDays: [1, 3, 7, 15, 30],
    defaultTtlDays: 7,
    downloadSessionTtl: 86_400,
    storageOrigins: ["mock://storage"],
    // as the hosted service: a client that forgets the proof of work must fail here too
    powRequired: true,
    enforcePaddedSizes: false,
    ...opts.config,
  };
  const verifyAbove = opts.verifyAbove ?? 256 * 1024 * 1024;
  const uploads = new Map<string, MockUpload>();
  const blobs = new Map<string, MockBlob>();
  const hook = async (op: string) => void (await opts.hook?.(op));
  const docs = new Map<string, MockDoc[]>();
  const issued = new Set<string>();
  const POW_BITS = 8;
  let powCounter = 0;
  const pickDocs = (docId: string): Map<number, MockDoc> => {
    const m = new Map<number, MockDoc>();
    for (const d of docs.get(docId) ?? []) {
      const cur = m.get(d.epoch);
      if (!cur || (!cur.anchored && (d.anchored || d.createdAt < cur.createdAt))) m.set(d.epoch, d);
    }
    return m;
  };

  const upload = (id: string, cap: string): MockUpload => {
    const u = uploads.get(id);
    if (!u || u.cap !== cap) throw err("NOT_FOUND", 404);
    if (u.expiresAt <= now() && u.state === "open") u.state = "expired";
    return u;
  };
  const alive = (b: MockBlob) => {
    if (b.state === "ready" && b.expiresAt !== null && b.expiresAt <= now()) b.state = "expired";
    return b;
  };
  const urlFor = (
    kind: "put" | "get",
    blobId: string,
    part: number,
    ttl: number,
  ): PresignedRequest => ({
    method: kind === "put" ? "PUT" : "GET",
    url: `mock://storage/${kind}/${blobId}/${part}?exp=${now() + ttl}`,
    headers: {},
    expiresAt: now() + ttl,
  });
  const parseUrl = (u: string) => {
    const m = /^mock:\/\/storage\/(put|get)\/([^/]+)\/(\d+)\?exp=(\d+)$/.exec(u);
    if (!m) throw err("STORAGE_BAD_URL", 400);
    return {
      kind: m[1] as "put" | "get",
      blobId: m[2] as string,
      part: Number(m[3]),
      exp: Number(m[4]),
    };
  };
  const expectedPartLen = (b: MockBlob, n: number) =>
    n < b.partCount ? b.partSize : b.size - b.partSize * (b.partCount - 1);

  const api: MockGateway = {
    state: { blobs },
    settle: () => {},
    anchor: () => {},
    async config() {
      await hook("config");
      return { ...cfg };
    },
    async initUpload(req: InitUploadRequest): Promise<InitUploadResponse> {
      await hook("initUpload");
      if (!req.blobs?.length) throw err("BAD_REQUEST", 400, "no blobs");
      if (cfg.powRequired) {
        const p = req.pow;
        if (!p || !issued.has(p.challenge) || !checkPow(p.challenge, p.x, POW_BITS)) {
          throw err("POW_REQUIRED", 429, "proof of work required");
        }
        issued.delete(p.challenge); // single use
      }
      const id = rand(13);
      const cap = rand(32);
      const u: MockUpload = { id, cap, state: "open", expiresAt: now() + 86_400, blobs: [] };
      const out: InitUploadResponse["blobs"] = [];
      const made: MockBlob[] = [];
      for (const b of req.blobs) {
        if (!Number.isInteger(b.size) || b.size < 1) throw err("BAD_REQUEST", 400, "bad size");
        if (b.size > cfg.maxBlobBytes) throw err("TOO_LARGE", 413);
        const ttl = b.ttlDays ?? cfg.defaultTtlDays;
        if (!cfg.ttlDays.includes(ttl)) throw err("BAD_REQUEST", 400, "bad ttl");
        const partCount = Math.ceil(b.size / cfg.partSize);
        const blob: MockBlob = {
          blobId: rand(13),
          uploadId: id,
          role: b.role,
          size: b.size,
          ...(b.sha256 ? { sha256: b.sha256 } : {}),
          mode: b.size <= cfg.partSize ? "single" : "multipart",
          partSize: cfg.partSize,
          partCount,
          parts: new Map(),
          state: "pending",
          ttlDays: ttl,
          expiresAt: null,
          downloadLimit: b.downloadLimit ?? null,
          downloadsUsed: 0,
          verifiers: (b.fetchVerifiers ?? []).map((v) => ({ ...v })),
          deleteVerifier: b.deleteVerifier,
          sessions: new Map(),
        };
        made.push(blob);
        out.push({
          blobId: blob.blobId,
          role: b.role,
          mode: blob.mode,
          partSize: blob.partSize,
          partCount,
          partUrls: Array.from({ length: Math.min(16, partCount) }, (_, i) =>
            // a single-request PUT lives 10 minutes (re-sign through /parts with [1]); parts live an hour
            urlFor("put", blob.blobId, i + 1, blob.mode === "single" ? 600 : 3600),
          ),
        });
      }
      for (const b of made) {
        blobs.set(b.blobId, b);
        u.blobs.push(b.blobId);
      }
      uploads.set(id, u);
      return { uploadId: id, uploadCap: cap, expiresAt: u.expiresAt, blobs: out };
    },
    async putPart(req, bytes) {
      await hook("putPart");
      const { kind, blobId, part, exp } = parseUrl(req.url);
      if (kind !== "put" || req.method !== "PUT") throw err("STORAGE_BAD_METHOD", 405);
      if (exp <= now()) throw err("STORAGE_EXPIRED", 403);
      const b = blobs.get(blobId);
      if (!b || b.state !== "pending") throw err("STORAGE_NOT_FOUND", 404);
      if (part < 1 || part > b.partCount) throw err("STORAGE_BAD_PART", 400);
      // the single-request PUT is write-once: a repeat is 'already uploaded', not an error to retry
      if (b.mode === "single" && b.parts.has(1)) throw err("ALREADY_UPLOADED", 409);
      if (bytes.length !== expectedPartLen(b, part))
        throw err("STORAGE_BAD_SIZE", 400, "part has the wrong size");
      const etag = (await sha256Hex(bytes)).slice(0, 32);
      b.parts.set(part, { bytes: bytes.slice(), etag });
      return etag;
    },
    async uploadStatus(id, cap): Promise<UploadStatusResponse> {
      await hook("uploadStatus");
      const u = upload(id, cap);
      return {
        state: u.state,
        expiresAt: u.expiresAt,
        blobs: u.blobs.map((bid) => {
          const b = alive(blobs.get(bid) as MockBlob);
          return {
            blobId: b.blobId,
            state: b.state === "pending" ? "pending" : b.state,
            mode: b.mode,
            partSize: b.partSize,
            partCount: b.partCount,
            parts:
              b.mode === "multipart"
                ? [...b.parts]
                    .sort((x, y) => x[0] - y[0])
                    .map(([partNumber, p]) => ({ partNumber, size: p.bytes.length, etag: p.etag }))
                : [],
            uploaded: b.mode === "single" && b.parts.has(1),
          };
        }),
      };
    },
    async partUrls(id, cap, blobId, partNumbers): Promise<PartsResponse> {
      await hook("partUrls");
      const u = upload(id, cap);
      const b = blobs.get(blobId);
      if (!b || !u.blobs.includes(blobId)) throw err("NOT_FOUND", 404);
      if (partNumbers.length > 100) throw err("BAD_REQUEST", 400);
      for (const n of partNumbers)
        if (n < 1 || n > b.partCount) throw err("BAD_REQUEST", 400, "bad part number");
      return { partUrls: partNumbers.map((n) => urlFor("put", blobId, n, 3600)) };
    },
    async completeUpload(id, cap, req: CompleteRequest): Promise<CompleteResponse> {
      await hook("completeUpload");
      const u = upload(id, cap);
      if (u.state !== "open" && u.state !== "completed") throw err("NOT_FOUND", 404);
      const result: CompleteResponse["blobs"] = [];
      for (const item of req.blobs) {
        const b = blobs.get(item.blobId);
        if (!b || !u.blobs.includes(b.blobId)) throw err("NOT_FOUND", 404);
        if (b.state === "pending") {
          if (b.parts.size !== b.partCount) throw err("INCOMPLETE", 422, "parts are missing");
          for (const p of item.parts ?? []) {
            if (b.parts.get(p.partNumber)?.etag !== p.etag) throw err("ETAG_MISMATCH", 422);
          }
          const data = new Uint8Array(b.size);
          let off = 0;
          for (let n = 1; n <= b.partCount; n++) {
            const part = (b.parts.get(n) as { bytes: Uint8Array }).bytes;
            data.set(part, off);
            off += part.length;
          }
          if (b.sha256 && (await sha256Hex(data)) !== b.sha256) {
            blobs.delete(b.blobId);
            throw err("HASH_MISMATCH", 422);
          }
          b.expiresAt = now() + b.ttlDays * 86_400;
          b.state = b.size > verifyAbove ? "verifying" : "ready";
        }
        result.push({
          blobId: b.blobId,
          state: b.state === "verifying" ? "verifying" : "ready",
          size: b.size,
          expiresAt: b.expiresAt as number,
        });
      }
      if (u.blobs.every((bid) => (blobs.get(bid) as MockBlob).state === "ready"))
        u.state = "completed";
      return { blobs: result };
    },
    async abortUpload(id, cap) {
      await hook("abortUpload");
      const u = upload(id, cap);
      u.state = "aborted";
      for (const bid of u.blobs) blobs.delete(bid);
    },
    async mintToken(blobId, req: TokenRequest): Promise<TokenResponse> {
      await hook("mintToken");
      const b = blobs.get(blobId);
      const h = await sha256Hex(fromB64url(req.token));
      const v = b?.verifiers.find((x) => x.kind === req.kind && x.h === h);
      // unknown blob and wrong token look the same: the gateway does not say which half was wrong
      if (!b || !v) throw err("NOT_FOUND", 404);
      alive(b);
      if (b.state === "withdrawn" || b.state === "deleted" || b.state === "expired")
        throw err("GONE", 410);
      if (b.state !== "ready") throw err("CONFLICT", 409, "the blob is not ready yet");
      const t = now();
      let session = req.session ? b.sessions.get(req.session) : undefined;
      if (session && (session.verifier !== h || session.expiresAt <= t)) session = undefined;
      let sessionId = req.session;
      if (!session) {
        if (b.downloadLimit !== null && b.downloadsUsed >= b.downloadLimit) {
          throw err("DOWNLOAD_LIMIT_REACHED", 429);
        }
        b.downloadsUsed += 1;
        sessionId = rand(16);
        session = {
          verifier: h,
          expiresAt: Math.min(t + cfg.downloadSessionTtl, b.expiresAt as number),
        };
        b.sessions.set(sessionId as string, session);
      }
      return {
        url: urlFor("get", blobId, 0, 300),
        expiresAt: t + 300,
        blobExpiresAt: b.expiresAt,
        session: sessionId as string,
        sessionExpiresAt: session.expiresAt,
        remainingDownloads:
          b.downloadLimit === null ? null : Math.max(0, b.downloadLimit - b.downloadsUsed),
      };
    },
    async pow(): Promise<PowChallengeResponse> {
      await hook("pow");
      const challenge = `mock.${++powCounter}.${rand(6)}`;
      issued.add(challenge);
      return { challenge, difficulty: cfg.powRequired ? POW_BITS : 0, expiresAt: now() + 300 };
    },
    async registerDoc(docId, cap, req: RegisterDocRequest): Promise<RegisterDocResponse> {
      await hook("registerDoc");
      const env = blobs.get(req.envelopeBlobId);
      const up = env ? uploads.get(env.uploadId) : undefined;
      if (!env || !up || up.cap !== cap) throw err("NOT_FOUND", 404);
      if (up.state !== "completed") throw err("CONFLICT", 409, "complete the upload first");
      for (const id of [
        req.envelopeBlobId,
        req.bodyBlobId,
        ...(req.rosterBlobId ? [req.rosterBlobId] : []),
        ...(req.sidecars ?? []),
      ]) {
        const b = blobs.get(id);
        if (!b || b.uploadId !== env.uploadId)
          throw err("FORBIDDEN", 403, "a blob does not belong to this upload");
        if (alive(b).state !== "ready") throw err("CONFLICT", 409, "a blob is not ready yet");
      }
      const body = blobs.get(req.bodyBlobId) as MockBlob;
      if (body.size !== req.sizePadded)
        throw err("BAD_REQUEST", 400, "sizePadded differs from the body blob's size");
      const list = docs.get(docId) ?? [];
      const same = list.find(
        (d) =>
          d.epoch === req.epoch &&
          d.manifestHash === req.manifestHash &&
          d.uploadId === env.uploadId,
      );
      if (!same) {
        list.push({
          epoch: req.epoch,
          manifestHash: req.manifestHash,
          roomId: req.roomId,
          uploadId: env.uploadId,
          envelopeBlob: req.envelopeBlobId,
          rosterBlob: req.rosterBlobId ?? null,
          bodyBlob: req.bodyBlobId,
          sidecars: req.sidecars ?? [],
          sizePadded: req.sizePadded,
          anchored: false,
          createdAt: now(),
        });
        docs.set(docId, list);
      }
      return {
        anchored: (same ?? (list[list.length - 1] as MockDoc)).anchored,
        expiresAt: now() + 86_400,
      };
    },
    async resolveDoc(docId): Promise<ResolveDocResponse> {
      await hook("resolveDoc");
      const picked = [...pickDocs(docId).values()].sort((a, b) => a.epoch - b.epoch);
      const last = picked[picked.length - 1];
      if (!last) throw err("NOT_FOUND", 404);
      return {
        roomId: last.roomId,
        network: "qorechain-diana",
        anchored: last.anchored,
        current: last.epoch,
        epochs: picked.map((d) => ({
          epoch: d.epoch,
          anchored: d.anchored,
          manifestHash: d.manifestHash,
          envelopeBlobId: d.envelopeBlob,
          ...(d.rosterBlob ? { rosterBlobId: d.rosterBlob } : {}),
          sidecars: d.sidecars,
          bodyBlobId: d.bodyBlob,
          sizePadded: d.sizePadded,
        })),
      };
    },
    async docBytes(docId, which, epoch) {
      await hook("docBytes");
      const picked = pickDocs(docId);
      if (picked.size === 0) throw err("NOT_FOUND", 404);
      const d = picked.get(epoch ?? Math.max(...picked.keys()));
      const id = which === "envelope" ? d?.envelopeBlob : d?.rosterBlob;
      const b = id ? blobs.get(id) : undefined;
      if (!b || alive(b).state !== "ready") throw err("NOT_FOUND", 404);
      const data = new Uint8Array(b.size);
      let off = 0;
      for (let n = 1; n <= b.partCount; n++) {
        const p = (b.parts.get(n) as { bytes: Uint8Array }).bytes;
        data.set(p, off);
        off += p.length;
      }
      return data;
    },
    async meta(blobId): Promise<MetaResponse> {
      await hook("meta");
      const b = blobs.get(blobId);
      if (!b || alive(b).state !== "ready") throw err("NOT_FOUND", 404);
      return { sizePadded: b.size };
    },
    async patchBlob(blobId, deleteToken, req: PatchRequest) {
      await hook("patchBlob");
      const b = await ownedBlob(blobId, deleteToken);
      if (alive(b).state === "expired") throw err("CONFLICT", 409, "the blob has expired");
      if (req.withdraw) b.state = "withdrawn";
      if (req.ttlDays !== undefined) {
        if (!cfg.ttlDays.includes(req.ttlDays)) throw err("BAD_REQUEST", 400);
        b.ttlDays = req.ttlDays;
        b.expiresAt = now() + req.ttlDays * 86_400;
      }
      if (req.downloadLimit !== undefined) b.downloadLimit = req.downloadLimit;
    },
    async deleteBlob(blobId, deleteToken) {
      await hook("deleteBlob");
      const b = await ownedBlob(blobId, deleteToken);
      b.state = "deleted";
      b.parts.clear();
    },
    async getBlob(req, range) {
      await hook("getBlob");
      const { kind, blobId, exp } = parseUrl(req.url);
      if (kind !== "get") throw err("STORAGE_BAD_METHOD", 405);
      if (exp <= now()) throw err("STORAGE_EXPIRED", 403);
      const b = blobs.get(blobId);
      if (!b || alive(b).state !== "ready") throw err("STORAGE_NOT_FOUND", 404);
      const data = new Uint8Array(b.size);
      let off = 0;
      for (let n = 1; n <= b.partCount; n++) {
        const p = (b.parts.get(n) as { bytes: Uint8Array }).bytes;
        data.set(p, off);
        off += p.length;
      }
      return range ? data.slice(range.start, range.end + 1) : data;
    },
  };
  api.anchor = (docId, epoch, manifestHash) => {
    const list = docs.get(docId) ?? [];
    const winner = list.find((d) => d.epoch === epoch && d.manifestHash === manifestHash);
    if (!winner) return;
    docs.set(
      docId,
      list.filter((d) => d.epoch !== epoch || d === winner),
    );
    winner.anchored = true;
  };
  api.settle = () => {
    for (const b of blobs.values()) if (b.state === "verifying") b.state = "ready";
    for (const u of uploads.values()) {
      if (
        u.state === "open" &&
        u.blobs.every((bid) => (blobs.get(bid) as MockBlob).state === "ready")
      )
        u.state = "completed";
    }
  };
  async function ownedBlob(blobId: string, deleteToken: string): Promise<MockBlob> {
    const b = blobs.get(blobId);
    if (!b) throw err("NOT_FOUND", 404);
    // the bearer is the raw 32-byte token as base64url; the gateway stored its SHA-256
    const ok = (await sha256Hex(fromB64url(deleteToken))) === b.deleteVerifier;
    if (!ok) throw err("NOT_FOUND", 404);
    return b;
  }
  return api;
}

export { toB64url, verifierHash } from "./tokens.js";
