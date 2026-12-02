// Hand-written request validators. Unknown fields are rejected so a client typo cannot silently drop a limit.

import { ApiError } from "@liro/service-kit";
import type {
  CompleteRequest,
  FetchVerifier,
  InitBlob,
  InitUploadRequest,
  PartsRequest,
  PatchRequest,
  ReceiptBundle,
  RegisterDocRequest,
  TokenRequest,
} from "./api.js";

const bad = (msg: string): never => {
  throw new ApiError("BAD_REQUEST", msg);
};

const ROLES = ["body", "envelope", "roster", "sidecar", "request"] as const;
const KINDS = ["member", "link", "request"] as const;
const HEX64 = /^[0-9a-f]{64}$/;
const VERIFIER_ID = /^[A-Za-z0-9_-]{1,64}$/;
const BLOB_ID = /^[a-z2-7]{26}$/;

function rec(v: unknown, what: string, allowed: readonly string[]): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v))
    return bad(`${what} must be an object`);
  const o = v as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!allowed.includes(k)) bad(`${what}: unknown field "${k}"`);
  return o;
}

function arr(v: unknown, what: string, max: number): unknown[] {
  if (!Array.isArray(v)) return bad(`${what} must be an array`);
  if (v.length > max) return bad(`${what} has too many entries`);
  return v;
}

function uint(v: unknown, what: string, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max)
    return bad(`${what} must be a whole number in ${min}..${max}`);
  return v;
}

function oneOf<T extends string>(v: unknown, what: string, set: readonly T[]): T {
  if (typeof v !== "string" || !set.includes(v as T))
    return bad(`${what} must be one of ${set.join(", ")}`);
  return v as T;
}

function hex64(v: unknown, what: string): string {
  if (typeof v !== "string" || !HEX64.test(v))
    return bad(`${what} must be 64 lowercase hex characters`);
  return v;
}

export function parseInit(body: unknown, maxBlobs = 16): InitUploadRequest {
  const o = rec(body, "request", ["blobs", "roomId", "pow", "voucher"]);
  const blobs = arr(o.blobs, "blobs", maxBlobs).map((b, i): InitBlob => {
    const r = rec(b, `blobs[${i}]`, [
      "role",
      "size",
      "sha256",
      "ttlDays",
      "downloadLimit",
      "fetchVerifiers",
      "deleteVerifier",
      "watchVerifier",
    ]);
    const out: InitBlob = {
      role: oneOf(r.role, "role", ROLES),
      size: uint(r.size, "size", 1),
      deleteVerifier: hex64(r.deleteVerifier, "deleteVerifier"),
    };
    if (r.sha256 !== undefined) out.sha256 = hex64(r.sha256, "sha256");
    if (r.watchVerifier !== undefined) out.watchVerifier = hex64(r.watchVerifier, "watchVerifier");
    if (r.ttlDays !== undefined) out.ttlDays = uint(r.ttlDays, "ttlDays", 1, 3650);
    if (r.downloadLimit !== undefined)
      out.downloadLimit =
        r.downloadLimit === null ? null : uint(r.downloadLimit, "downloadLimit", 1, 1_000_000);
    if (r.fetchVerifiers !== undefined) {
      out.fetchVerifiers = arr(r.fetchVerifiers, "fetchVerifiers", 4096).map(
        (f, j): FetchVerifier => {
          const v = rec(f, `fetchVerifiers[${j}]`, ["kind", "id", "h"]);
          if (typeof v.id !== "string" || !VERIFIER_ID.test(v.id))
            return bad("fetchVerifiers.id is invalid");
          return { kind: oneOf(v.kind, "kind", KINDS), id: v.id, h: hex64(v.h, "h") };
        },
      );
    }
    return out;
  });
  if (blobs.length === 0) bad("blobs must not be empty");
  const out: InitUploadRequest = { blobs };
  if (o.pow !== undefined) {
    const p = rec(o.pow, "pow", ["challenge", "x"]);
    if (typeof p.challenge !== "string" || p.challenge.length > 256)
      bad("pow.challenge is invalid");
    if (typeof p.x !== "string" || p.x.length > 64) bad("pow.x is invalid");
    out.pow = { challenge: p.challenge as string, x: p.x as string };
  }
  if (o.roomId !== undefined) {
    if (typeof o.roomId !== "string" || !HEX64.test(o.roomId))
      bad("roomId must be 64 lowercase hex characters");
    out.roomId = o.roomId as string;
  }
  if (o.voucher !== undefined) {
    if (
      typeof o.voucher !== "string" ||
      o.voucher.length === 0 ||
      o.voucher.length > 12_000 ||
      !/^[A-Za-z0-9_-]+$/.test(o.voucher)
    )
      bad("voucher is invalid");
    out.voucher = o.voucher as string;
  }
  return out;
}

export function parseParts(body: unknown): PartsRequest {
  const o = rec(body, "request", ["partNumbers"]);
  const nums = arr(o.partNumbers, "partNumbers", 100).map((n) => uint(n, "partNumber", 1, 10_000));
  if (nums.length === 0) bad("partNumbers must not be empty");
  return { partNumbers: nums };
}

export function parseComplete(body: unknown): CompleteRequest {
  const o = rec(body, "request", ["blobs"]);
  const blobs = arr(o.blobs, "blobs", 64).map((b) => {
    const r = rec(b, "blob", ["blobId", "parts"]);
    if (typeof r.blobId !== "string" || !BLOB_ID.test(r.blobId)) return bad("blobId is invalid");
    const out: CompleteRequest["blobs"][number] = { blobId: r.blobId };
    if (r.parts !== undefined) {
      out.parts = arr(r.parts, "parts", 10_000).map((p) => {
        const q = rec(p, "part", ["partNumber", "etag"]);
        if (typeof q.etag !== "string" || q.etag.length > 128) return bad("etag is invalid");
        return { partNumber: uint(q.partNumber, "partNumber", 1, 10_000), etag: q.etag };
      });
    }
    return out;
  });
  if (blobs.length === 0) bad("blobs must not be empty");
  return { blobs };
}

export function parseToken(body: unknown): TokenRequest {
  const o = rec(body, "request", ["kind", "token", "session", "proof", "receiptBundle"]);
  if (typeof o.token !== "string" || o.token.length > 128) return bad("token is invalid");
  const out: TokenRequest = { kind: oneOf(o.kind, "kind", KINDS), token: o.token };
  if (o.session !== undefined) {
    if (typeof o.session !== "string" || !BLOB_ID.test(o.session)) bad("session is invalid");
    out.session = o.session as string;
  }
  if (o.proof !== undefined) out.proof = o.proof;
  if (o.receiptBundle !== undefined) {
    const b = rec(o.receiptBundle, "receiptBundle", ["receipt", "card", "list", "rotations"]);
    const b64 = (v: unknown, what: string, max: number): string => {
      if (typeof v !== "string" || v.length === 0 || v.length > max || !/^[A-Za-z0-9_-]+$/.test(v))
        return bad(`receiptBundle.${what} is invalid`);
      return v;
    };
    const bundle: ReceiptBundle = {
      receipt: b64(b.receipt, "receipt", 12_000),
      card: b64(b.card, "card", 24_000),
      list: b64(b.list, "list", 90_000),
    };
    if (b.rotations !== undefined) {
      if (!Array.isArray(b.rotations) || b.rotations.length > 4)
        return bad("receiptBundle.rotations is a list of at most 4");
      bundle.rotations = b.rotations.map((r, i) => b64(r, `rotations[${i}]`, 24_000));
    }
    out.receiptBundle = bundle;
  }
  return out;
}

export function parsePatch(body: unknown): PatchRequest {
  const o = rec(body, "request", ["ttlDays", "downloadLimit", "withdraw"]);
  const out: PatchRequest = {};
  if (o.ttlDays !== undefined) out.ttlDays = uint(o.ttlDays, "ttlDays", 1, 3650);
  if (o.downloadLimit !== undefined)
    out.downloadLimit =
      o.downloadLimit === null ? null : uint(o.downloadLimit, "downloadLimit", 1, 1_000_000);
  if (o.withdraw !== undefined) {
    if (o.withdraw !== true) bad("withdraw must be true");
    out.withdraw = true;
  }
  if (Object.keys(out).length === 0) bad("nothing to change");
  return out;
}

export function parseRegister(body: unknown): RegisterDocRequest {
  const o = rec(body, "request", [
    "roomId",
    "epoch",
    "manifestHash",
    "envelopeBlobId",
    "rosterBlobId",
    "bodyBlobId",
    "sidecars",
    "sizePadded",
  ]);
  const blobId = (v: unknown, what: string): string => {
    if (typeof v !== "string" || !BLOB_ID.test(v)) return bad(`${what} is invalid`);
    return v;
  };
  const out: RegisterDocRequest = {
    roomId: hex64(o.roomId, "roomId"),
    epoch: uint(o.epoch, "epoch", 0, 1_000_000),
    manifestHash: hex64(o.manifestHash, "manifestHash"),
    envelopeBlobId: blobId(o.envelopeBlobId, "envelopeBlobId"),
    bodyBlobId: blobId(o.bodyBlobId, "bodyBlobId"),
    sizePadded: uint(o.sizePadded, "sizePadded", 1),
  };
  if (o.rosterBlobId !== undefined) out.rosterBlobId = blobId(o.rosterBlobId, "rosterBlobId");
  if (o.sidecars !== undefined) {
    out.sidecars = arr(o.sidecars, "sidecars", 16).map((x) => blobId(x, "sidecars[]"));
  }
  return out;
}

export function parseDocId(v: string): string {
  if (!HEX64.test(v)) throw new ApiError("NOT_FOUND", "not found");
  return v;
}
