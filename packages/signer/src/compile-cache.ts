import { mkdirSync, statSync } from "node:fs";
import module from "node:module";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

/**
 * Let Node keep the compiled form of the modules this CLI loads, so every start after the first skips compiling
 * about 7 MB of dependencies (measured: 0.38 s -> 0.29 s per command).
 *
 * The cache is code, so it is kept in a directory only this user can write (mode 700 under the user's existing cache
 * directory, never the world-writable /tmp where another local user could plant a poisoned entry; a directory owned
 * by someone else or writable by others is refused), and
 * LIRO_NO_COMPILE_CACHE=1 turns it off. Any failure (an old Node without the API, a read-only home) is ignored:
 * the CLI just starts slower.
 */
export function cacheDir(env: NodeJS.ProcessEnv = process.env): string {
  return join(env.XDG_CACHE_HOME || join(homedir(), ".cache"), "liro-signer", "compile-cache");
}

/** One directory level: created private if missing, and trusted only if this user owns it and nobody else can write to it. */
function privateDir(path: string): void {
  try {
    mkdirSync(path, { mode: 0o700 }); // NOT recursive: Node's recursive mkdir can spin forever on odd paths (/proc/x)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
  }
  const st = statSync(path);
  const uid = process.getuid?.();
  if (!st.isDirectory() || (uid !== undefined && st.uid !== uid) || (st.mode & 0o022) !== 0) {
    throw new Error(`${path} is not a private directory of this user`);
  }
}

export async function enableCompileCache(env: NodeJS.ProcessEnv = process.env): Promise<boolean> {
  if (env.LIRO_NO_COMPILE_CACHE === "1") return false;
  const enable = (module as { enableCompileCache?: (dir?: string) => unknown }).enableCompileCache;
  if (typeof enable !== "function") return false;
  try {
    const dir = cacheDir(env);
    // the user's cache directory must already exist (we never create it, or any path above it); below it we create
    // and check each level
    const base = dirname(dirname(dir));
    if (!statSync(base).isDirectory()) return false;
    privateDir(dirname(dir));
    privateDir(dir);
    enable(dir);
    return true;
  } catch {
    return false;
  }
}
