import {
  closeSync,
  fstatSync,
  fsyncSync,
  mkdirSync,
  openSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { SignerError } from "../config.js";
import { readBounded } from "../files.js";
import { type KeystoreFile, parseKeystoreFile } from "./crypto.js";
import { assertNoBridge } from "./lock.js";

/** A keystore holds a mnemonic, seeds and the DEK cache: far above a card, far below a body. */
export const KEYSTORE_MAX_BYTES = 16 * 1024 * 1024;

/** `$XDG_CONFIG_HOME/liro/keystore.json`, else `~/.config/liro/keystore.json`. */
export function defaultKeystorePath(env: NodeJS.ProcessEnv = process.env): string {
  return join(env.XDG_CONFIG_HOME || join(homedir(), ".config"), "liro", "keystore.json");
}

/**
 * Like ssh with a private key: a keystore other users can read or write is refused (KEYSTORE_PERMISSIONS), not
 * silently used. The file must also belong to the current user.
 */
function assertPrivate(path: string, st: { mode: number; uid: number; isFile(): boolean }): void {
  if (!st.isFile()) {
    throw new SignerError("KEYSTORE_PERMISSIONS", `${path} is not a regular file`);
  }
  const uid = process.getuid?.();
  if (uid !== undefined && st.uid !== uid) {
    throw new SignerError("KEYSTORE_PERMISSIONS", `${path} belongs to another user`);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new SignerError(
      "KEYSTORE_PERMISSIONS",
      `${path} is readable or writable by other users (mode ${(st.mode & 0o777).toString(8)}): run chmod 600 on it`,
    );
  }
}

export function readKeystoreFile(
  path: string,
  opts: { allowWeakKdf?: boolean } = {},
): KeystoreFile {
  let st: ReturnType<typeof statSync>;
  try {
    st = statSync(path);
  } catch {
    throw new SignerError("KEYSTORE_MISSING", `no keystore at ${path}: create one with keys init`);
  }
  assertPrivate(path, st);
  const bytes = readBounded(path, KEYSTORE_MAX_BYTES, "keystore");
  let raw: unknown;
  try {
    raw = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new SignerError("KEYSTORE_CORRUPT", `${path} is not JSON`);
  }
  return parseKeystoreFile(raw, opts.allowWeakKdf);
}

/** The keystore's directory: created private (0700), one level only, and checked if it already exists. */
function ensurePrivateDir(dir: string): void {
  try {
    mkdirSync(dir, { mode: 0o700 }); // NOT recursive: the parent (the user's config directory) must already exist
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") {
      throw new SignerError(
        "KEYSTORE_PERMISSIONS",
        `cannot create ${dir}: its parent directory must exist (${(err as NodeJS.ErrnoException).code ?? "error"})`,
      );
    }
  }
  const st = statSync(dir);
  const uid = process.getuid?.();
  if (!st.isDirectory() || (uid !== undefined && st.uid !== uid) || (st.mode & 0o022) !== 0) {
    throw new SignerError(
      "KEYSTORE_PERMISSIONS",
      `${dir} is not a private directory of this user (it must not be writable by others)`,
    );
  }
}

/**
 * Write atomically: a temporary file in the same directory (mode 0600, exclusive), written fully and fsynced, then
 * renamed over the target, then the directory is fsynced. A crash leaves the old keystore or the new one, never half
 * of either. Refuses to overwrite unless `overwrite` (init must not destroy an existing keystore).
 */
export function writeKeystoreFile(
  path: string,
  file: KeystoreFile,
  opts: {
    overwrite?: boolean /** the bridge itself, which holds the keystore */;
    viaBridge?: boolean;
  } = {},
): void {
  // a CLI rewrite while the bridge runs could roll one of its counters back
  if (opts.overwrite && !opts.viaBridge) assertNoBridge(path);
  const dir = dirname(path);
  ensurePrivateDir(dir);
  if (!opts.overwrite) {
    try {
      statSync(path);
      throw new SignerError("EXISTS", `${path} already exists; refusing to overwrite a keystore`);
    } catch (err) {
      if (err instanceof SignerError) throw err;
    }
  }
  const tmp = join(dir, `.${basename(path)}.${process.pid}.tmp`);
  const fd = openSync(tmp, "wx", 0o600);
  try {
    const bytes = Buffer.from(`${JSON.stringify(file, null, 2)}\n`, "utf8");
    let off = 0;
    while (off < bytes.length) off += writeSync(fd, bytes, off);
    fsyncSync(fd);
    if ((fstatSync(fd).mode & 0o077) !== 0) {
      throw new SignerError("KEYSTORE_PERMISSIONS", "the temporary keystore is not private");
    }
  } catch (err) {
    closeSync(fd);
    try {
      unlinkSync(tmp);
    } catch {
      // nothing to clean
    }
    throw err;
  }
  closeSync(fd);
  try {
    renameSync(tmp, path);
  } catch (err) {
    try {
      unlinkSync(tmp);
    } catch {
      // nothing to clean
    }
    throw err;
  }
  const dfd = openSync(dir, "r");
  try {
    fsyncSync(dfd);
  } finally {
    closeSync(dfd);
  }
}
