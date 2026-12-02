import { type Network, SignerError } from "../config.js";
import { defaultKeystorePath } from "../keystore/file.js";
import { acquireBridgeLock } from "../keystore/lock.js";
import { type KeystoreSession, openKeystoreSession } from "../keystore/session.js";
import type { PassphraseReader } from "../keystore/sources.js";
import { chainContextFrom } from "./chain-context.js";
import { b64u } from "./crypto.js";
import { type EscrowContext, liveEscrowContext, resolveEscrow } from "./escrow-chain.js";
import type { ChainContext } from "./routes.js";
import { type RunningBridge, startBridge } from "./server.js";
import { COMMANDS_HELP, Terminal } from "./terminal.js";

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
  /** print a one-click pairing link at start (the same as typing `p`) */
  pairLink?: boolean;
  /** exact origins of vaults that may be enrolled (`--vault-origin`, repeatable) */
  vaultOrigins?: string[];
  /** tests only: accept the cheap KDF parameters of test keystores */
  allowWeakKdf?: boolean;
}

export interface ServeDeps {
  terminal: Terminal;
  passphrase: PassphraseReader;
  now?: () => number;
  /** tests only: the escrow instead of the profile's (or the development override's) */
  escrow?: () => Promise<EscrowContext>;
  /** tests only: the chain context instead of the one built from the environment */
  chain?: () => Promise<ChainContext>;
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

/**
 * A debugger attached to this process can read the memory the keys are in (SPEC-BRIDGE §7): the bridge refuses to start
 * under `--inspect*` (in the command line or in NODE_OPTIONS) or with the inspector already listening.
 */
export function assertNoInspector(
  env: NodeJS.ProcessEnv = process.env,
  execArgv: readonly string[] = process.execArgv,
  inspectorOpen: () => boolean = () => false,
): void {
  const flagged = [...execArgv, ...(env.NODE_OPTIONS ?? "").split(/\s+/u)].some((a) =>
    /^--(inspect|debug)(-brk|-wait|-port)?(=|$)/u.test(a),
  );
  if (flagged || inspectorOpen()) {
    throw new SignerError(
      "INSPECTOR_ATTACHED",
      "the bridge holds keys in memory and will not run under a debugger or inspector: remove --inspect from the command line and NODE_OPTIONS",
    );
  }
}

export async function runServe(o: ServeOptions, d: ServeDeps): Promise<Serving> {
  assertNoInspector();
  // the escrow is decided before anything is unlocked: a refused override stops the bridge here
  const target = d.escrow ? undefined : resolveEscrow(o.net, { dev: o.dev ?? false });
  const live = target ? liveEscrowContext(o.net, target) : undefined;
  const escrowFactory = d.escrow ?? (live ? async () => live : undefined);
  const now = d.now ?? Date.now;
  const idleMs = o.idleLockMs ?? DEFAULT_IDLE_LOCK_MS;
  let ks: KeystoreSession | undefined;
  let stopped = false;
  let finish: () => void = () => {};
  const done = new Promise<void>((r) => (finish = r));
  const keystorePath = o.keystorePath ?? defaultKeystorePath();
  // one bridge per keystore, and no CLI write while it runs (its counters must not be rolled back)
  const release = acquireBridgeLock(keystorePath);

  const open = async (): Promise<KeystoreSession> => {
    const s = await openKeystoreSession({
      path: keystorePath,
      passphrase: () => d.passphrase("Keystore passphrase: "),
      ...(o.allowWeakKdf ? { allowWeakKdf: true } : {}),
    });
    // the bridge serves ONE network: a keystore made for another is refused, not used
    if (s.handle.network !== o.net.profile) {
      s.lock();
      throw new SignerError(
        "NETWORK_MISMATCH",
        `this keystore is for ${s.handle.network}, the bridge serves ${o.net.profile}`,
      );
    }
    return s;
  };

  // the terminal's own reader must not see the passphrase line the person types now: it is paused for the prompt
  d.terminal.suspend();
  try {
    ks = await open(); // starts locked: nothing is served until the passphrase was right
  } catch (err) {
    release();
    throw err;
  } finally {
    d.terminal.resume();
  }
  // the V2 contract the bridge verifies against (LIRO_ROOMS_ADDRESS); without it open/seal answer "not configured"
  const chainFactory = d.chain ?? chainContextFrom(o.net);
  let bridge: Awaited<ReturnType<typeof startBridge>>;
  try {
    bridge = await startBridge({
      port: o.port ?? DEFAULT_PORT,
      origins: o.origins,
      dev: o.dev ?? false,
      ...(o.vaultOrigins?.length ? { vaultOrigins: o.vaultOrigins } : {}),
      network: o.net.profile ?? "diana",
      profile: o.net.profile ?? "diana",
      ui: d.terminal,
      handle: () => ks?.handle,
      keystore: () => ks,
      net: o.net,
      ...(chainFactory ? { chain: chainFactory } : {}),
      ...(escrowFactory ? { escrow: escrowFactory } : {}),
      now,
    });
  } catch (err) {
    // a taken port, bad origins: nothing stays unlocked and the keystore is free again
    ks?.lock();
    ks = undefined;
    release();
    throw err;
  }

  const lock = (): void => {
    ks?.lock();
    ks = undefined;
    bridge.seals.wipeAll(); // documents waiting to be finished hold keys
    bridge.signed.wipeAll();
    bridge.sessions.endAll();
  };
  const unlock = async (): Promise<void> => {
    if (ks) return;
    d.terminal.suspend();
    try {
      ks = await open();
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
    release();
    d.terminal.close();
    finish();
  };

  // 15 minutes without a request locks it; the passphrase is needed again
  const timer = setInterval(() => {
    if (ks && now() - bridge.lastActivityAt() > idleMs) {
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
      if (!s) return false;
      bridge.seals.wipeSession(s.id);
      bridge.signed.wipeSession(s.id);
      return bridge.sessions.end(s.id);
    },
    lock,
    unlock,
    pairLink: (n) => {
      const i = n === undefined ? 0 : n - 1;
      const origin = o.origins[i];
      if (!Number.isInteger(i) || origin === undefined) {
        throw new SignerError(
          "BAD_REQUEST",
          `there is no origin number ${n}: ${o.origins.length} configured`,
        );
      }
      const a = bridge.pairings.armLink(origin);
      const link = `${origin}/#liro-pair=${b64u(a.secret)}&port=${bridge.port}`;
      a.secret.fill(0);
      return { origin, link, seconds: Math.round((a.expiresAt - now()) / 1000) };
    },
    quit: () => void stop(),
  };

  d.terminal.note(
    `liro bridge ${bridge.bridgeId} serving ${o.net.profile} on 127.0.0.1:${bridge.port}`,
  );
  d.terminal.note(`account ${ks.handle.address}`);
  d.terminal.note(`allowed origins: ${o.origins.join(", ")}`);
  d.terminal.note(COMMANDS_HELP);
  if (o.pairLink) {
    const r = d.terminal.commands.pairLink();
    d.terminal.note(
      `pairing link for ${r.origin} (open it in the browser; works once, ${r.seconds} s):`,
    );
    d.terminal.note(`  ${r.link}`);
  }
  return { bridge, isLocked: () => ks === undefined, lock, unlock, stop, done };
}
