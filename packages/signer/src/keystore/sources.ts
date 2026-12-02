import { readSync } from "node:fs";
import { createInterface } from "node:readline";
import { Writable } from "node:stream";
import { SignerError } from "../config.js";
import { decryptKeystore } from "./crypto.js";
import { decodeKeystoreData } from "./data.js";
import { defaultKeystorePath, readKeystoreFile } from "./file.js";
import { handleFromData, type KeyHandle, type KeySource, legacyKeystoreData } from "./handle.js";

/**
 * The ways to obtain a KeyHandle (SPEC-KEYS §2.1):
 *   keystore  the default: an encrypted file, unlocked with a passphrase typed at a terminal;
 *   fd        CI and scripts: the mnemonic read ONCE from a file descriptor, never from the environment or argv;
 *   env       tests and the demo only: refused unless LIRO_ALLOW_ENV_KEYS=1;
 *   external  reserved for an HSM or hardware signer: the interface below, which REQUIRES hedged signing.
 * None of them puts a secret on a command line, and none writes one to process.env.
 */

/** A passphrase prompt that never echoes. Injected in tests; `ttyPassphrase` is the real one. */
export type PassphraseReader = (prompt: string) => Promise<string>;

/**
 * One line from `input` with nothing echoed, then the prompt is closed. The line is taken BEFORE the interface is closed:
 * `close()` emits "close" synchronously, so a close handler that rejects would beat the resolve that follows it (this is
 * what made every real passphrase prompt fail with "the prompt was closed"). A close WITHOUT a line (end of input,
 * Ctrl-D) is the refusal.
 */
export function readHiddenLine(
  input: NodeJS.ReadableStream,
  prompt: string,
  out: NodeJS.WritableStream,
): Promise<string> {
  return new Promise((resolve, reject) => {
    out.write(prompt);
    const muted = new Writable({ write: (_c, _e, cb) => cb() });
    const rl = createInterface({
      input,
      output: muted,
      terminal: Boolean((input as { isTTY?: boolean }).isTTY),
    });
    let done = false;
    rl.once("line", (line) => {
      done = true;
      rl.close();
      out.write("\n");
      resolve(line);
    });
    rl.once("close", () => {
      if (!done) reject(new SignerError("NO_TTY", "the passphrase prompt was closed"));
    });
  });
}

/** Read a passphrase from the controlling terminal with echo off. Refuses when there is no terminal. */
export const ttyPassphrase: PassphraseReader = (prompt) => {
  if (!process.stdin.isTTY || !process.stderr.isTTY) {
    return Promise.reject(
      new SignerError(
        "NO_TTY",
        "the keystore passphrase is read from a terminal (echo off); there is none here. Use the fd key source for scripts.",
      ),
    );
  }
  // The prompt goes to stderr (stdout stays JSON); typed characters are swallowed by a muted output stream.
  return readHiddenLine(process.stdin, prompt, process.stderr);
};

export interface KeystoreSourceOptions {
  path?: string;
  passphrase: () => Promise<string>;
  /** tests only: accept the cheap KDF parameters of test keystores */
  allowWeakKdf?: boolean;
}

export function keystoreSource(opts: KeystoreSourceOptions): KeySource {
  return {
    kind: "keystore",
    async unlock(): Promise<KeyHandle> {
      const path = opts.path ?? defaultKeystorePath();
      const file = readKeystoreFile(path, { allowWeakKdf: opts.allowWeakKdf ?? false });
      const pass = await opts.passphrase();
      const plain = decryptKeystore(file, pass, { allowWeakKdf: opts.allowWeakKdf ?? false });
      try {
        const data = decodeKeystoreData(plain);
        if (data.network !== file.network || data.address !== file.address) {
          throw new SignerError(
            "KEYSTORE_CORRUPT",
            "the keystore's header and content name different accounts",
          );
        }
        return await handleFromData(data, "keystore");
      } finally {
        plain.fill(0);
      }
    },
  };
}

/** Read a mnemonic from a descriptor in one go, bounded: 1 KiB is far more than 24 words. */
function readFdBounded(fd: number): string {
  const buf = Buffer.alloc(1025);
  let total = 0;
  for (;;) {
    const n = readSync(fd, buf, total, buf.length - total, null);
    if (n === 0) break;
    total += n;
    if (total > 1024)
      throw new SignerError("INVALID_ARGUMENT", "the key descriptor holds more than a mnemonic");
  }
  const text = buf.subarray(0, total).toString("utf8");
  buf.fill(0);
  return text.trim().replace(/\s+/g, " ");
}

export interface FdSourceOptions {
  fd?: number;
  network?: string;
  /** tests only */
  read?: (fd: number) => string;
}

/** The mnemonic comes from a file descriptor (default 3). A legacy account: generation 0 is mnemonic-derived. */
export function fdSource(opts: FdSourceOptions = {}): KeySource {
  return {
    kind: "fd",
    async unlock() {
      const fd = opts.fd ?? 3;
      if (!Number.isInteger(fd) || fd < 3 || fd > 255) {
        throw new SignerError("INVALID_ARGUMENT", "the key descriptor must be 3 or higher");
      }
      let mnemonic: string;
      try {
        mnemonic = (opts.read ?? readFdBounded)(fd);
      } catch (err) {
        if (err instanceof SignerError) throw err;
        throw new SignerError(
          "NO_MNEMONIC",
          `could not read a mnemonic from file descriptor ${fd}`,
        );
      }
      if (!mnemonic) throw new SignerError("NO_MNEMONIC", `file descriptor ${fd} is empty`);
      return handleFromData(
        await legacyKeystoreData({ mnemonic, network: opts.network ?? "diana" }),
        "fd",
      );
    },
  };
}

/** `QORE_MNEMONIC` from the environment: tests and the demo only. Refused unless LIRO_ALLOW_ENV_KEYS=1. */
export function envSource(env: NodeJS.ProcessEnv = process.env): KeySource {
  return {
    kind: "env",
    async unlock() {
      if (env.LIRO_ALLOW_ENV_KEYS !== "1") {
        throw new SignerError(
          "ENV_KEYS_DISABLED",
          "keys from the environment are for tests and the demo: set LIRO_ALLOW_ENV_KEYS=1, or create a keystore with keys init",
        );
      }
      const m = env.QORE_MNEMONIC?.trim().replace(/\s+/g, " ");
      if (!m) throw new SignerError("NO_MNEMONIC", "QORE_MNEMONIC is not set");
      return handleFromData(await legacyKeystoreData({ mnemonic: m, network: "diana" }), "env");
    },
  };
}

/**
 * The interface an HSM or hardware ML-DSA signer must meet. It takes message bytes and returns a signature; it never
 * exposes a key. `hedged` MUST be true: a source that can only sign deterministically is refused (K-6), because
 * deterministic ML-DSA signatures are exposed to fault-injection attacks.
 */
export interface ExternalSigner {
  readonly hedged: boolean;
  publicKey(): Uint8Array;
  sign(message: Uint8Array): Promise<Uint8Array>;
}

export function assertHedgedExternal(s: ExternalSigner): void {
  if (s.hedged !== true) {
    throw new SignerError(
      "EXTERNAL_NOT_HEDGED",
      "this external signer only signs deterministically: refused (ML-DSA signatures here must be hedged)",
    );
  }
}
