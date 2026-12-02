import { LiroError } from "@liro/envelope";
import { SignerError } from "./config.js";

/**
 * EXIT CODES, the same for every command:
 *   0  done / authentic
 *   1  failed: the chain, the contract or a check said no, or the network could not be reached (fails closed)
 *   2  usage or input error: a mistyped flag, a missing argument, an unreadable or malformed input file, a missing
 *      mnemonic. Nothing was sent and nothing was verified.
 *   3  `verify-envelope` only: partially verified (nothing failed, but a required check could not be completed)
 * The codes below are the SignerError/LiroError codes that mean "the command line or an input was wrong".
 */
const USAGE_CODES = new Set([
  "INVALID_ARGUMENT",
  "FILE_NOT_FOUND",
  "FILE_TOO_LARGE",
  "CARD_FILE_INVALID",
  "CARDS_DIR_MISSING",
  "NO_MNEMONIC",
  "BAD_MNEMONIC",
  "TEST_MNEMONIC",
  "NOT_A_PERSONA",
  "NO_TTY",
  "KEYSTORE_DECRYPT_FAILED",
  "KEYSTORE_MISSING",
  "ENV_KEYS_DISABLED",
]);
/** Envelope errors about the input itself (a file that is not an envelope), as opposed to a verdict on a valid one. */
const LIRO_USAGE_CODES = new Set(["INVALID_ARGUMENT", "MALFORMED_MANIFEST", "BODY_TOO_LARGE"]);
const FS_USAGE_CODES = new Set(["ENOENT", "ENOTDIR", "EISDIR", "EACCES"]);

export function exitCodeForError(err: unknown): 1 | 2 {
  if (err instanceof SignerError) return USAGE_CODES.has(err.code) ? 2 : 1;
  if (err instanceof LiroError) return LIRO_USAGE_CODES.has(err.code) ? 2 : 1;
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && FS_USAGE_CODES.has(code) ? 2 : 1;
}
