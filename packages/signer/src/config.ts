import { assertCanSend, type NetworkProfile, ProfileError, profileFromEnv } from "@liro/envelope";
import { redact, registerSecret } from "./redact.js";
export interface Network {
  chainId: string;
  rest: string;
  rpc: string;
  evmRpc: string;
  /** Force a sign-bytes form instead of asking the node (offline tests). */
  signBytesVersion?: "v1" | "v2";
  /** EVM chain id of the profile (default: the testnet's). */
  evmChainId?: number;
  /** The profile this network came from. */
  profile?: string;
}

export class SignerError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(redact(message));
    this.name = "SignerError";
  }
}

/**
 * The network, from the profile (LIRO_NETWORK or the global --network flag; default diana) plus optional endpoint
 * overrides from the environment. Refuses anything that is not that profile's chain: a stray QORE_CHAIN_ID or a
 * hostile endpoint can never aim a tx at another chain. A profile without endpoints (mainnet) needs every endpoint
 * from the environment, and still cannot send (see assertSendAllowed).
 */
export function networkFromEnv(env: NodeJS.ProcessEnv = process.env): Network {
  const profile = profileOrRefuse(env);
  const chainId = env.QORE_CHAIN_ID ?? profile.chainId;
  if (chainId !== profile.chainId) {
    throw new SignerError(
      "NETWORK_REFUSED",
      `network ${profile.id} is ${profile.chainId}; got QORE_CHAIN_ID=${chainId}`,
    );
  }
  const pick = (name: string, fromEnv: string | undefined, fromProfile: string | undefined) => {
    const v = fromEnv ?? fromProfile;
    if (!v) {
      throw new SignerError(
        "NETWORK_REFUSED",
        `no ${name} endpoint is known for ${profile.id}: set ${name} (nothing is guessed)`,
      );
    }
    return v.replace(/\/+$/, "");
  };
  return {
    chainId,
    rest: pick("QORE_REST", env.QORE_REST, profile.endpoints.rest),
    rpc: pick("QORE_RPC", env.QORE_RPC, profile.endpoints.rpc),
    evmRpc: pick("QORE_EVM_RPC", env.QORE_EVM_RPC, profile.endpoints.evmRpc),
    evmChainId: profile.evmChainId,
    profile: profile.id,
  };
}

/** The selected profile, or a refusal in the signer's own error type (an unknown or not-enabled network is a usage error). */
export function profileOrRefuse(env: NodeJS.ProcessEnv = process.env): NetworkProfile {
  try {
    return profileFromEnv(env);
  } catch (err) {
    if (err instanceof ProfileError) {
      throw new SignerError("INVALID_ARGUMENT", err.message);
    }
    throw err;
  }
}

/** Every send goes through this: a network without a pinned deployment (mainnet) refuses, whatever the flags say. */
export function assertSendAllowed(env: NodeJS.ProcessEnv = process.env): void {
  const profile = profileOrRefuse(env);
  try {
    assertCanSend(profile);
  } catch (err) {
    if (err instanceof ProfileError) throw new SignerError("NETWORK_REFUSED", err.message);
    throw err;
  }
}

/** The mnemonic once read from the process environment (see readMnemonic). */
let held: string | undefined;

const normalise = (m: string | undefined) => m?.trim().replace(/\s+/g, " ");

/**
 * The mnemonic comes from the environment only, never from a file the CLI opens, a flag or the browser.
 *
 * When it is read from the real process environment it is MOVED: `QORE_MNEMONIC` is deleted from `process.env` at
 * once and the value is kept in this module only, so nothing started afterwards by this process (a child process,
 * a library that copies the environment, a crash report that dumps it) can inherit or print it. What this cannot
 * do: Node has already loaded the variable at start-up, so the operating system's own record of the starting
 * environment (for example /proc/<pid>/environ, readable by the same user and by root) still holds it; keep the
 * persona files mode 600 and do not run the CLI where other users can read process data.
 * A custom `env` (tests) is read as given and left alone.
 */
export function readMnemonic(env: NodeJS.ProcessEnv = process.env): string {
  const fromProcess = env === process.env;
  const m = normalise(env.QORE_MNEMONIC) ?? (fromProcess ? held : undefined);
  if (!m) {
    throw new SignerError(
      "NO_MNEMONIC",
      "QORE_MNEMONIC is not set. Export it in this shell (or use node --env-file=<file>); " +
        "it is never read from a flag, a file the CLI opens, or the browser.",
    );
  }
  if (fromProcess) {
    held = m;
    registerSecret(m);
    delete process.env.QORE_MNEMONIC;
  }
  return m;
}

/**
 * Whether a mnemonic is available from the environment: set in `env`, or, for the real process environment, already read
 * once and scrubbed from it (a command may load its identity more than once).
 */
export function hasEnvMnemonic(env: NodeJS.ProcessEnv = process.env): boolean {
  return normalise(env.QORE_MNEMONIC) !== undefined || (env === process.env && held !== undefined);
}

/** A copy of the environment without the mnemonic: what any child process of the signer must be started with. */
export function scrubbedEnv(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const { QORE_MNEMONIC: _drop, ...rest } = env;
  return rest;
}

/**
 * Published BIP-39 test mnemonics. Their accounts exist on real networks, funded and used by strangers (the all-"abandon"
 * account on diana held 713,888 uqor and a window of its own when checked), so a transaction signed with one would
 * move someone else's funds. Dry runs with them are fine (the tests rely on that); sending is refused.
 */
const TEST_VECTORS = new Set([
  "legal winner thank year wave sausage worth useful legal winner thank yellow",
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
  "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
  // Hardhat / Foundry (anvil) default development mnemonic: its accounts are funded and drained on every public chain
  "test test test test test test test test test test test junk",
]);

export function isKnownTestMnemonic(mnemonic: string): boolean {
  const words = normalise(mnemonic)?.toLowerCase().split(" ") ?? [];
  if (TEST_VECTORS.has(words.join(" "))) return true;
  // the "abandon ... about/agent/art" and "zoo ... vote/wrong" families of every length
  const body = words.slice(0, -1);
  return (
    body.length >= 11 && (body.every((w) => w === "abandon") || body.every((w) => w === "zoo"))
  );
}

/** The mnemonic for a command that signs: a dry run may use anything, a live send never a published test vector. */
export function readSigningMnemonic(live: boolean, env: NodeJS.ProcessEnv = process.env): string {
  const m = readMnemonic(env);
  if (live && isKnownTestMnemonic(m)) {
    throw new SignerError(
      "TEST_MNEMONIC",
      "QORE_MNEMONIC is a published BIP-39 test mnemonic: its account is real and belongs to strangers, so nothing is sent with it (dry runs are fine). Make your own with init-persona.",
    );
  }
  return m;
}
