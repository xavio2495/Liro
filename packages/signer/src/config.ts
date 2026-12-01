import { LIRO } from "@liro/envelope";
import { redact, registerSecret } from "./redact.js";
export interface Network {
  chainId: string;
  rest: string;
  rpc: string;
  evmRpc: string;
  /** Force a sign-bytes form instead of asking the node (offline tests). */
  signBytesVersion?: "v1" | "v2";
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

const DIANA: string = LIRO.chainId;

/** Testnet only. Any other chain id is refused so a stray env var can never aim a tx at mainnet. */
export function networkFromEnv(env: NodeJS.ProcessEnv = process.env): Network {
  const chainId = env.QORE_CHAIN_ID ?? DIANA;
  if (chainId !== DIANA) {
    throw new SignerError(
      "NETWORK_REFUSED",
      `liro-signer only runs against ${DIANA}; got QORE_CHAIN_ID=${chainId}`,
    );
  }
  const rest = (env.QORE_REST ?? "https://api-testnet.qore.host").replace(/\/+$/, "");
  const rpc = (env.QORE_RPC ?? "https://rpc-testnet.qore.host").replace(/\/+$/, "");
  const evmRpc = (env.QORE_EVM_RPC ?? "https://evm-testnet.qore.host").replace(/\/+$/, "");
  return { chainId, rest, rpc, evmRpc };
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

/** A copy of the environment without the mnemonic: what any child process of the signer must be started with. */
export function scrubbedEnv(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const { QORE_MNEMONIC: _drop, ...rest } = env;
  return rest;
}
