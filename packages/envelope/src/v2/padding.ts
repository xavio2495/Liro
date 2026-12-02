// Padmé and the size classes (SPEC-ENVELOPE-V2 §4). Pure functions, shared with the gateway.
export const CHUNK_SIZE = 1 << 20;
export const GCM_TAG = 16;
export const MAX_ENVELOPE_BYTES = 8 * 1024 * 1024;

/** Padmé(L): overhead at most 12 %, and Padmé(Padmé(L)) = Padmé(L). */
export function padme(length: number): number {
  if (!Number.isSafeInteger(length) || length < 0)
    throw new RangeError("length must be a non-negative integer");
  if (length < 2) return length;
  const e = Math.floor(Math.log2(length));
  const s = Math.floor(Math.log2(e)) + 1;
  const z = e - s;
  const unit = 2 ** z;
  return Math.ceil(length / unit) * unit;
}

export const chunkCount = (paddedPlain: number): number =>
  Math.max(1, Math.ceil(paddedPlain / CHUNK_SIZE));
/** Ciphertext size of a padded plaintext: the plaintext plus a 16-byte tag per chunk. */
export const sizePadded = (paddedPlain: number): number =>
  paddedPlain + GCM_TAG * chunkCount(paddedPlain);

/** Plaintext size classes of the file index (SPEC-ENVELOPE-V2 §6.1): coarse on purpose, because the size is public. */
export const INDEX_CLASSES = [4096, 16_384, 65_536, 262_144, 1 << 20, 4 << 20] as const;
/** The class a header of `4 + headerLen` bytes is padded to, or null when it is too large. */
export const indexClass = (prefixLength: number): number | null =>
  INDEX_CLASSES.find((c) => c >= prefixLength) ?? null;

/** Plaintext size classes of a preview (SPEC-ENVELOPE-V2 §6.2): coarse on purpose, because the ciphertext size is public. */
export const THUMB_CLASSES = [16 * 1024, 64 * 1024, 256 * 1024] as const;
/** Whether `n` is the ciphertext size of a preview of one of the classes (the plaintext plus one 16-byte tag). */
export const isThumbSize = (n: number): boolean => THUMB_CLASSES.some((c) => c + GCM_TAG === n);

export type SizeRole = "body" | "sidecar" | "roster" | "envelope" | "request" | "index";

/** Whether `size` is a valid ciphertext size for the role. A coarse-size policy hint, not a security check. */
export function isPaddedSize(role: SizeRole, size: number): boolean {
  if (!Number.isSafeInteger(size)) return false;
  if (role === "body" || role === "sidecar" || role === "roster") {
    const n = Math.ceil(size / (CHUNK_SIZE + GCM_TAG));
    const p = size - GCM_TAG * n;
    return n >= 1 && p >= 16 && Math.ceil(p / CHUNK_SIZE) === n && padme(p) === p;
  }
  if (role === "index") return INDEX_CLASSES.some((c) => size === sizePadded(c));
  if (role === "envelope" || role === "request") return size >= 1 && size <= MAX_ENVELOPE_BYTES;
  throw new RangeError("unknown role");
}
