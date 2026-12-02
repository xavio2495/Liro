import type { KeyHandle } from "./keystore/handle.js";
import { keystoreSource } from "./keystore/sources.js";

export interface UnlockKeyOptions {
  /** the encrypted keystore file; default: the user's keystore path */
  path?: string;
  /** where the passphrase comes from: a service reads it from a mounted secret file, never a terminal */
  passphrase: () => Promise<string>;
}

/**
 * The library's one key-handling entry: open an ENCRYPTED keystore with its passphrase and get an opaque handle. A
 * service (the gas sponsor) uses it to sign its own transactions. It deliberately offers nothing else: no environment
 * or file-descriptor key source, no terminal prompt, no mnemonic input, and no way to accept the cheap test KDF.
 * The handle wipes its secrets on `lock()`.
 */
export function unlockKey(opts: UnlockKeyOptions): Promise<KeyHandle> {
  return keystoreSource({
    passphrase: opts.passphrase,
    ...(opts.path !== undefined ? { path: opts.path } : {}),
  }).unlock();
}
