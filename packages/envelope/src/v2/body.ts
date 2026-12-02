// The public way to seal and open a body (SPEC-ENVELOPE-V2 §3.4, §5.3). `openBody` derives the key schedule and checks the
// key commitment in constant time BEFORE any chunk is decrypted, so a non-committing AEAD cannot be used to present one
// ciphertext under two keys. `openStream` and `sealStream` stay internal: nothing outside this package opens a body
// without the commitment check.
import { wipe } from "./crypto.js";
import { V2Error } from "./errors.js";
import { type BodySchedule, bodySchedule, checkBodyCommit } from "./schedule.js";
import { type OpenOptions, openStream, type SealedStream, sealStream } from "./stream.js";

export interface SealBodyInput {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  salt16: Uint8Array;
  /** The padded bundle plaintext. */
  plaintext: Uint8Array;
  chunkSize?: number;
  /** For tests: receives the derived schedule, to check that it is wiped. */
  onSchedule?: (s: BodySchedule) => void;
}

export interface SealedBody extends SealedStream {
  bodyCommit: Uint8Array;
}

export async function sealBody(i: SealBodyInput): Promise<SealedBody> {
  const s = bodySchedule(i.dek, i.bodyCtx, i.salt16);
  i.onSchedule?.(s);
  try {
    const sealed = await sealStream(
      i.plaintext,
      { encKey: s.encKey, noncePrefix: s.noncePrefix, bodyCtx: i.bodyCtx },
      i.chunkSize,
    );
    return { ...sealed, bodyCommit: s.bodyCommit.slice() };
  } finally {
    wipe(s.encKey, s.noncePrefix, s.bodyCommit);
  }
}

export interface OpenBodyInput extends Pick<OpenOptions, "onChunk" | "decrypt"> {
  dek: Uint8Array;
  bodyCtx: Uint8Array;
  salt16: Uint8Array;
  /** From the signed manifest. */
  bodyCommit: Uint8Array;
  chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>;
  chunkCount: number;
  expectedRoot: Uint8Array;
  chunkSize?: number;
  onSchedule?: (s: BodySchedule) => void;
}

/** Commitment first, then the chunks. Returns plaintext chunks only after the last chunk and the root verify (or [] with a sink). */
export async function openBody(i: OpenBodyInput): Promise<Uint8Array[]> {
  if (!checkBodyCommit(i.bodyCommit, i.dek, i.bodyCtx, i.salt16)) {
    throw new V2Error(
      "KEY_COMMITMENT_MISMATCH",
      "the key does not match the document's key commitment",
    );
  }
  const s = bodySchedule(i.dek, i.bodyCtx, i.salt16);
  i.onSchedule?.(s);
  try {
    return await openStream(
      i.chunks,
      { encKey: s.encKey, noncePrefix: s.noncePrefix, bodyCtx: i.bodyCtx },
      {
        chunkCount: i.chunkCount,
        expectedRoot: i.expectedRoot,
        ...(i.chunkSize !== undefined ? { chunkSize: i.chunkSize } : {}),
        ...(i.onChunk ? { onChunk: i.onChunk } : {}),
        ...(i.decrypt ? { decrypt: i.decrypt } : {}),
      },
    );
  } finally {
    wipe(s.encKey, s.noncePrefix, s.bodyCommit);
  }
}
