import { type Network, SignerError } from "../config.js";
import { defaultKeystorePath } from "../keystore/file.js";
import type { KeyHandle } from "../keystore/handle.js";
import { keystoreSource, type PassphraseReader } from "../keystore/sources.js";
import { type RunningBridge, startBridge } from "./server.js";
import { Terminal } from "./terminal.js";

/**
 * `liro-signer serve` (SPEC-BRIDGE §2): the bridge in the user's terminal. It starts locked, reads the keystore
 * passphrase from the terminal (never the command line or the environment), prints every request line (never bodies,
 * tokens or keys), locks after the idle time and on exit (every key wiped, every session ended), and refuses to start when
 * its port is taken. It uses the same key handle and the same rules as the CLI: it adds no new way to sign.
 */
export const DEFAULT_PORT = 41763;
export const DEFAULT_IDLE_LOCK_MS = 15 * 60_000;

export interface ServeOptions {
  net: Network;
  origins: string[];
  port?: number;
  dev?: boolean;
  keystorePath?: string;
  idleLockMs?: number;
  /** tests only: accept the cheap KDF parameters of test keystores */
  allowWeakKdf?: boolean;
}

export interface ServeDeps {
  terminal: Terminal;
  passphrase: PassphraseReader;
  now?: () => number;
  /** how often the idle check runs (default 10 s) */
  idleCheckMs?: number;
  log?: (line: string) => void;
}

export interface Serving {
  bridge: RunningBridge;
  isLocked(): boolean;
  lock(): void;
  unlock(): Promise<void>;
  /** wipes every key, ends every session and closes the port; resolves once everything is closed */
  stop(): Promise<void>;
  /** resolves when the user quits from the terminal or `stop` is called */
  done: Promise<void>;
}

export async function runServe(o: ServeOptions, d: ServeDeps): Promise<Serving> {
  const now = d.now ?? Date.now;
  const idleMs = o.idleLockMs ?? DEFAULT_IDLE_LOCK_MS;
  let handle: KeyHandle | undefined;
  let stopped = false;
  let finish: () => void = () => {};
  const done = new Promise<void>((r) => (finish = r));

  const open = async (): Promise<KeyHandle> => {
    const h = await keystoreSource({
      ...(o.keystorePath ? { path: o.keystorePath } : { path: defaultKeystorePath() }),
      passphrase: () => d.passphrase("Keystore passphrase: "),
      ...(o.allowWeakKdf ? { allowWeakKdf: true } : {}),
    }).unlock();
    // the bridge serves ONE network: a keystore made for another is refused, not used
    if (h.network !== o.net.profile) {
      h.lock();
      throw new SignerError(
        "NETWORK_MISMATCH",
        `this keystore is for ${h.network}, the bridge serves ${o.net.profile}`,
      );
    }
    return h;
  };

  handle = await open(); // starts locked: nothing is served until the passphrase was right
  const bridge = await startBridge({
    port: o.port ?? DEFAULT_PORT,
    origins: o.origins,
    dev: o.dev ?? false,
    network: o.net.profile ?? "diana",
    profile: o.net.profile ?? "diana",
    ui: d.terminal,
    handle: () => handle,
    now,
  });

  const lock = (): void => {
    handle?.lock();
    handle = undefined;
    bridge.sessions.endAll();
  };
  const unlock = async (): Promise<void> => {
    if (handle) return;
    d.terminal.suspend();
    try {
      handle = await open();
    } finally {
      d.terminal.resume();
    }
  };
  const stop = async (): Promise<void> => {
    if (stopped) return;
    stopped = true;
    clearInterval(timer);
    lock();
    await bridge.close();
    d.terminal.close();
    finish();
  };

  // 15 minutes without a request locks it; the passphrase is needed again
  const timer = setInterval(() => {
    if (handle && now() - bridge.lastActivityAt() > idleMs) {
      lock();
      d.terminal.note(
        "idle: locked. Every key was wiped and every session ended; type u to unlock",
      );
    }
  }, d.idleCheckMs ?? 10_000);
  timer.unref?.();

  d.terminal.commands = {
    sessions: () =>
      bridge.sessions.list().map((s) => ({
        id: s.id,
        origin: s.origin,
        createdAt: s.createdAt,
        expiresAt: s.expiresAt,
      })),
    kill: (i) => {
      const s = bridge.sessions.list()[i];
      return s ? bridge.sessions.end(s.id) : false;
    },
    lock,
    unlock,
    quit: () => void stop(),
  };

  d.terminal.note(
    `liro bridge ${bridge.bridgeId} serving ${o.net.profile} on 127.0.0.1:${bridge.port}`,
  );
  d.terminal.note(`account ${handle.address}`);
  d.terminal.note(`allowed origins: ${o.origins.join(", ")}`);
  d.terminal.note("commands: s (sessions)  k <n> (end session n)  l (lock)  u (unlock)  q (quit)");
  return { bridge, isLocked: () => handle === undefined, lock, unlock, stop, done };
}
