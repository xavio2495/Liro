// Every failure a client can see. The body never carries a secret, a token or a path.
export type ErrorCode =
  | "BAD_REQUEST"
  | "SIZE_NOT_PADDED"
  | "UNAUTHORIZED"
  | "FORBIDDEN"
  | "NOT_FOUND"
  | "CONFLICT"
  | "GONE"
  | "TOO_LARGE"
  | "UNSUPPORTED_MEDIA_TYPE"
  | "HASH_MISMATCH"
  | "UPLOAD_INCOMPLETE"
  | "RATE_LIMITED"
  | "QUOTA_EXCEEDED"
  | "DOWNLOAD_LIMIT_REACHED"
  | "POW_REQUIRED"
  | "UNAVAILABLE"
  | "INTERNAL";

const STATUS: Record<ErrorCode, number> = {
  BAD_REQUEST: 400,
  SIZE_NOT_PADDED: 400,
  UNAUTHORIZED: 401,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  CONFLICT: 409,
  GONE: 410,
  TOO_LARGE: 413,
  UNSUPPORTED_MEDIA_TYPE: 415,
  HASH_MISMATCH: 422,
  UPLOAD_INCOMPLETE: 422,
  RATE_LIMITED: 429,
  QUOTA_EXCEEDED: 429,
  DOWNLOAD_LIMIT_REACHED: 429,
  POW_REQUIRED: 429,
  UNAVAILABLE: 503,
  INTERNAL: 500,
};

export class ApiError extends Error {
  readonly status: number;
  constructor(
    readonly code: ErrorCode,
    message: string,
    readonly retryAfter?: number,
  ) {
    super(message);
    this.name = "ApiError";
    this.status = STATUS[code];
  }
}

/** One body for "unknown id" and "wrong token", so ids cannot be probed. */
export const notFound = (): ApiError => new ApiError("NOT_FOUND", "not found");
