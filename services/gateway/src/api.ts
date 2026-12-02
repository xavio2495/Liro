// Request and response types of the gateway HTTP API (SPEC-SERVICES §2). Types only: no runtime code, no server
// imports, so the web build and the CLI can import this file without pulling anything in.

export type BlobRole = "body" | "envelope" | "roster" | "sidecar" | "request";
export type VerifierKind = "member" | "link" | "request";

export interface PresignedRequest {
  method: "GET" | "PUT";
  url: string;
  /** Headers the client must send unchanged. */
  headers: Record<string, string>;
  /** Unix seconds. */
  expiresAt: number;
}

export interface ErrorBody {
  error: { code: string; message: string; retryAfter?: number };
}

export interface ConfigResponse {
  maxBlobBytes: number;
  partSize: number;
  ttlDays: number[];
  defaultTtlDays: number;
  downloadSessionTtl: number;
  /** Every origin a browser talks to for this gateway (API plus bucket), for the build-time CSP. */
  storageOrigins: string[];
  powRequired: boolean;
  /** Blob sizes must be valid padded sizes (init answers 400 SIZE_NOT_PADDED otherwise). */
  enforcePaddedSizes: boolean;
}

export interface FetchVerifier {
  kind: VerifierKind;
  /** Opaque label, e.g. "m" for the shared member verifier. */
  id: string;
  /** hex SHA-256 of the 32-byte token. */
  h: string;
}

export interface InitBlob {
  role: BlobRole;
  /** Padded size in bytes. */
  size: number;
  /** hex SHA-256 of the whole blob; verified once at complete. */
  sha256?: string;
  ttlDays?: number;
  downloadLimit?: number | null;
  fetchVerifiers?: FetchVerifier[];
  /** hex SHA-256 of the 32-byte delete token. */
  deleteVerifier: string;
  /** hex SHA-256 of a separate 32-byte watch token: the relay only notifies a sender who can present it. */
  watchVerifier?: string;
}

export interface InitUploadRequest {
  blobs: InitBlob[];
  /** bytes32 (64 lowercase hex, no 0x). */
  roomId?: string;
  /** Solution of a GET /v1/pow challenge; required for anonymous uploads when proof of work is on. */
  pow?: { challenge: string; x: string };
  /** A room-signed budget (base64url): the room pays for this upload (needs roomId). */
  voucher?: string;
}

export interface PowChallengeResponse {
  challenge: string;
  /** Leading zero bits of SHA-256(challenge + ":" + x) the solution needs. */
  difficulty: number;
  expiresAt: number;
}

export interface InitBlobResponse {
  blobId: string;
  role: BlobRole;
  mode: "single" | "multipart";
  partSize: number;
  partCount: number;
  /** Single mode: one PUT (10 minutes, write-once). Multipart: parts 1..n (at most the first 16); ask for the rest with the parts call. */
  partUrls: PresignedRequest[];
}

export interface InitUploadResponse {
  uploadId: string;
  /** Bearer capability for every later call on this upload. Shown once. */
  uploadCap: string;
  expiresAt: number;
  blobs: InitBlobResponse[];
}

export interface UploadStatusBlob {
  blobId: string;
  state: "pending" | "verifying" | "ready" | "withdrawn" | "expiring" | "deleted" | "expired";
  mode: "single" | "multipart";
  partSize: number;
  partCount: number;
  /** Multipart: parts the storage actually holds. Single: empty. */
  parts: { partNumber: number; size: number; etag: string }[];
  /** Single mode: whether the object is already there. */
  uploaded: boolean;
}

export interface UploadStatusResponse {
  state: "open" | "completed" | "aborted" | "expired";
  expiresAt: number;
  blobs: UploadStatusBlob[];
}

export interface PartsRequest {
  partNumbers: number[];
}
export interface PartsResponse {
  partUrls: PresignedRequest[];
}

export interface CompleteRequest {
  blobs: { blobId: string; parts?: { partNumber: number; etag: string }[] }[];
}
/** HTTP 200 when every blob is ready; HTTP 202 when some are still `verifying` (poll GET /v1/uploads/:id). */
export interface CompleteResponse {
  blobs: { blobId: string; state: "ready" | "verifying"; size: number; expiresAt: number }[];
}

export interface TokenRequest {
  kind: VerifierKind;
  /** The 32-byte fetch token, base64url. */
  token: string;
  /** The session id from an earlier mint; re-signs inside a session are free. */
  session?: string;
  proof?: unknown;
  /** In a room that requires receipts: the reader's signed receipt and what proves it (all base64url). */
  receiptBundle?: ReceiptBundle;
}
export interface ReceiptBundle {
  /** The signed access receipt. */
  receipt: string;
  /** The device card the receipt names. */
  card: string;
  /** The account's signed device list that names the card. */
  list: string;
  /** Rotation certificates of the account, when it has rotated since the card was signed. */
  rotations?: string[];
}
export interface TokenResponse {
  url: PresignedRequest;
  expiresAt: number;
  /** When the blob itself expires (null: never). Drives the download page's countdown. */
  blobExpiresAt: number | null;
  session: string;
  sessionExpiresAt: number;
  /** Null when the blob has no download limit. */
  remainingDownloads: number | null;
}

/** Deliberately minimal: identical for unknown, expired and deleted ids. State and expiry come with a valid token. */
export interface MetaResponse {
  sizePadded: number;
}

export interface PatchRequest {
  ttlDays?: number;
  downloadLimit?: number | null;
  withdraw?: true;
}

// ---- docId resolve and register (SPEC-SERVICES §2.6). A "bytes32" is 64 lowercase hex characters, no 0x prefix. ----

export interface RegisterDocRequest {
  /** bytes32 */
  roomId: string;
  epoch: number;
  /** bytes32: the manifest hash the sender computed (and anchors). */
  manifestHash: string;
  envelopeBlobId: string;
  rosterBlobId?: string;
  bodyBlobId: string;
  sidecars?: string[];
  /** Must equal the body blob's declared size. */
  sizePadded: number;
}

export interface RegisterDocResponse {
  anchored: boolean;
  /**
   * True when this epoch of the document is already anchored through ANOTHER upload (so this registration will not be
   * served). The first upload's blobs are the ones the page reads; there is nothing more for this sender to do.
   */
  alreadyAnchored?: boolean;
  /** When this registration is dropped if it is still not anchored (Unix seconds). */
  expiresAt: number;
}

export interface ResolvedEpoch {
  epoch: number;
  anchored: boolean;
  manifestHash: string;
  envelopeBlobId: string;
  rosterBlobId?: string;
  sidecars: string[];
  bodyBlobId: string;
  sizePadded: number;
}

export interface ResolveDocResponse {
  roomId: string;
  network: string;
  /** Whether the current epoch is anchored. A hint only: the page checks the chain itself. */
  anchored: boolean;
  current: number;
  epochs: ResolvedEpoch[];
}
