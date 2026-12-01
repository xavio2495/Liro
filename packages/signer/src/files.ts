import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { FILE_LIMITS } from "@liro/envelope";
import { SignerError } from "./config.js";

/**
 * EVERY file the signer reads goes through `readBounded`. The files come from other people (an envelope, a body, a
 * card) or from the shell (a pipe, a device), and the CLI holds them whole in memory, so each read has a ceiling:
 *   - it must be a regular file (a FIFO, a device such as /dev/zero or a directory has no honest size);
 *   - the size is taken from the open descriptor (no stat-then-read race) and refused above the limit BEFORE any byte
 *     is read;
 *   - the read itself never goes past the limit, so a file that grows while it is read cannot exhaust memory.
 */
export const READ_LIMITS = {
  /** the plaintext to seal, and the ciphertext body (a 16-byte tag and the nonce on top of the plaintext) */
  body: FILE_LIMITS.bodyBytes + 1024,
  envelope: FILE_LIMITS.envelopeBytes,
  card: FILE_LIMITS.cardBytes,
  /** a `seal` output or other small JSON handed to a command */
  json: FILE_LIMITS.cardBytes,
  /** a Foundry artifact (ABI and creation code) from the local build */
  artifact: 16 * 1024 * 1024,
} as const;

export function readBounded(path: string, limit: number, what = "file"): Buffer {
  // O_NONBLOCK: open(2) on a FIFO with no writer blocks for ever; this way it opens at once and fstat says "not a file".
  // (It has no effect on a regular file.) O_NOFOLLOW is not used: a symlink to a real file is a normal thing to pass.
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new SignerError("INVALID_ARGUMENT", `${what} ${path} is not a regular file`);
    }
    if (st.size > limit) {
      throw new SignerError(
        "FILE_TOO_LARGE",
        `${what} ${path} is ${st.size} bytes; the limit is ${limit}`,
      );
    }
    // one byte of slack: a file that grew since fstat is noticed instead of silently truncated
    const buf = Buffer.allocUnsafe(Math.min(st.size, limit) + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
    }
    if (total !== st.size) {
      throw new SignerError(
        total > st.size ? "FILE_TOO_LARGE" : "INVALID_ARGUMENT",
        `${what} ${path} changed while it was being read`,
      );
    }
    return buf.subarray(0, total);
  } finally {
    closeSync(fd);
  }
}

/** A bounded read, decoded as UTF-8 JSON. */
export function readJsonBounded(path: string, limit: number, what = "file"): unknown {
  const text = readBounded(path, limit, what).toString("utf8");
  try {
    return JSON.parse(text);
  } catch {
    throw new SignerError("INVALID_ARGUMENT", `${what} ${path} is not valid JSON`);
  }
}
