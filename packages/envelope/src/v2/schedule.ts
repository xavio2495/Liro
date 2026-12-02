// Key schedules (SPEC-ENVELOPE-V2 §3.4, §3.5). The DEK is never a cipher key: every key is derived with KMAC256.
import { concat, equalCt, h, kmac, u8, u32, wipe } from "./crypto.js";

export interface BodySchedule {
  encKey: Uint8Array;
  /** 128-bit collision-resistant key commitment (adjacent output of the same KMAC call as encKey). */
  bodyCommit: Uint8Array;
  noncePrefix: Uint8Array;
}

/** okm = KMAC256(DEK, bodyCtx ‖ salt16, 568 bits, "liro/v2/body") split 32 / 32 / 7. */
export function bodySchedule(
  dek: Uint8Array,
  bodyCtx: Uint8Array,
  salt16: Uint8Array,
): BodySchedule {
  if (dek.length !== 32) throw new RangeError("the DEK is 32 bytes");
  if (salt16.length !== 16) throw new RangeError("the body salt is 16 bytes");
  const okm = kmac("BODY", dek, concat(bodyCtx, salt16), 71);
  return {
    encKey: okm.slice(0, 32),
    bodyCommit: okm.slice(32, 64),
    noncePrefix: okm.slice(64, 71),
  };
}

export interface SidecarSchedule {
  encKey: Uint8Array;
  noncePrefix: Uint8Array;
}

/** Thumbnails (kind 2), keyed by the DEK: KMAC256(DEK, bodyCtx ‖ kind ‖ index, 312 bits, "liro/v2/sidecar"). */
export function thumbnailSchedule(
  dek: Uint8Array,
  bodyCtx: Uint8Array,
  index: number,
): SidecarSchedule {
  const okm = kmac("SIDECAR", dek, concat(bodyCtx, u8(2), u32(index)), 39);
  return { encKey: okm.slice(0, 32), noncePrefix: okm.slice(32, 39) };
}

/** The file index (kind 3), keyed by the DEK: KMAC256(DEK, bodyCtx ‖ 3 ‖ 0, 312 bits, "liro/v2/sidecar"). */
export function fileIndexSchedule(dek: Uint8Array, bodyCtx: Uint8Array): SidecarSchedule {
  const okm = kmac("SIDECAR", dek, concat(bodyCtx, u8(3), u32(0)), 39);
  return { encKey: okm.slice(0, 32), noncePrefix: okm.slice(32, 39) };
}

/** The sealed roster (kind 1), keyed by the member-only roster key RK, never by the DEK. */
export function rosterSchedule(rk: Uint8Array, bodyCtx: Uint8Array): SidecarSchedule {
  if (rk.length !== 32) throw new RangeError("the roster key is 32 bytes");
  const okm = kmac("ROSTER", rk, concat(bodyCtx, u8(1), u32(0)), 39);
  return { encKey: okm.slice(0, 32), noncePrefix: okm.slice(32, 39) };
}

export const rosterKeyCommit = (rk: Uint8Array, bodyCtx: Uint8Array): Uint8Array =>
  h("ROSTER_KEY", rk, bodyCtx);

/** Checked in constant time BEFORE the first chunk is decrypted. */
export function checkBodyCommit(
  expected: Uint8Array,
  dek: Uint8Array,
  bodyCtx: Uint8Array,
  salt16: Uint8Array,
): boolean {
  const s = bodySchedule(dek, bodyCtx, salt16);
  try {
    return equalCt(expected, s.bodyCommit);
  } finally {
    wipe(s.encKey, s.noncePrefix, s.bodyCommit);
  }
}

/**
 * The fetch token a member of a document presents to the gateway (SPEC-ENVELOPE-V2 §3.5, DESIGN-V2 §5.1):
 * KMAC256(DEK, contentId, 256 bits, "liro/v2/member-fetch"). The gateway holds only its SHA-256, registered at upload, and a
 * member derives it from the document key, which is why it is derived where the DEK is (the local signer) and handed to the page.
 */
export const memberFetchToken = (dek: Uint8Array, contentId: Uint8Array): Uint8Array => {
  if (dek.length !== 32) throw new RangeError("the document key is 32 bytes");
  if (contentId.length !== 16) throw new RangeError("a content id is 16 bytes");
  return kmac("MEMBER_FETCH", dek, contentId, 32);
};
