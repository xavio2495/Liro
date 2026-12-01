import type { PresignedRequest } from "../api.js";

export type { PresignedRequest };

export interface PartInfo {
  partNumber: number;
  size: number;
  etag: string;
}

export interface ByteRange {
  start: number;
  /** Inclusive. */
  end: number;
}

/** Blob classes drive the S3 lifecycle backstop: `drop` objects never live past 32 days, `room` past 367 (§2.5). */
export type BlobClass = "drop" | "room";

export interface BlobStorage {
  readonly kind: "fs" | "s3";
  /** Single-request upload (blob <= partSize). */
  presignPut(
    key: string,
    o: { size: number; ttlSeconds: number; blobClass: BlobClass },
  ): Promise<PresignedRequest>;
  createMultipart(
    key: string,
    o: { size: number; blobClass: BlobClass },
  ): Promise<{ providerUploadId: string }>;
  presignPart(
    key: string,
    providerUploadId: string,
    partNumber: number,
    o: { size: number; ttlSeconds: number },
  ): Promise<PresignedRequest>;
  /** The resume source of truth. Never trust client-reported parts. */
  listParts(key: string, providerUploadId: string): Promise<PartInfo[]>;
  completeMultipart(
    key: string,
    providerUploadId: string,
    parts: { partNumber: number; etag: string }[],
  ): Promise<{ size: number }>;
  abortMultipart(key: string, providerUploadId: string): Promise<void>;
  /** Range is allowed (an unsigned header). */
  presignGet(key: string, o: { ttlSeconds: number }): Promise<PresignedRequest>;
  head(key: string): Promise<{ size: number } | null>;
  /** Server-side reads only (hash verification, small public blobs). */
  read(key: string, range?: ByteRange): Promise<ReadableStream<Uint8Array>>;
  /** Moves the lifecycle class of an existing object (S3: PutObjectTagging). Called BEFORE the database row changes. */
  retag(key: string, blobClass: BlobClass): Promise<void>;
  /** Idempotent. */
  delete(key: string): Promise<void>;
}

export const BLOB_KEY_RE = /^blobs\/[a-z2-7]{2}\/[a-z2-7]{26}$/;

export const keyFor = (blobId: string): string => `blobs/${blobId.slice(0, 2)}/${blobId}`;

/** ETags arrive quoted from S3 and from our fs adapter's headers; compare them unquoted. */
export const normEtag = (e: string): string => e.replace(/^"|"$/g, "");
