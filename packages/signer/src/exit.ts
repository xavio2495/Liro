import { SignerError } from "./config.js";

/** Error codes that mean "the command line or an input file was wrong", not "verification failed". */
const USAGE_CODES = new Set([
  "INVALID_ARGUMENT",
  "FILE_NOT_FOUND",
  "FILE_TOO_LARGE",
  "CARD_FILE_INVALID",
]);
const FS_USAGE_CODES = new Set(["ENOENT", "ENOTDIR", "EISDIR", "EACCES"]);

/**
 * Exit code of a command that threw. `verify-envelope` separates a mistyped command or unreadable input (2)
 * from a verification that ran and failed (1), so a script can tell them apart. Every other command keeps 1.
 * (A verification that ran reports through its exit code 0 / 1 / 3 and never throws for a failed check.)
 */
export function exitCodeForError(cmd: string | undefined, err: unknown): 1 | 2 {
  if (cmd !== "verify-envelope") return 1;
  if (err instanceof SignerError) return USAGE_CODES.has(err.code) ? 2 : 1;
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && FS_USAGE_CODES.has(code) ? 2 : 1;
}
