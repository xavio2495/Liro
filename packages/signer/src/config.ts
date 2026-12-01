import { LIRO } from "@liro/envelope";
import { redact } from "./redact.js";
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

/** The mnemonic comes from the environment only, never from a file, flag or the browser. */
export function readMnemonic(env: NodeJS.ProcessEnv = process.env): string {
  const m = env.QORE_MNEMONIC?.trim().replace(/\s+/g, " ");
  if (!m) {
    throw new SignerError(
      "NO_MNEMONIC",
      "QORE_MNEMONIC is not set. Export it in this shell (or use node --env-file=<file>); " +
        "it is never read from a flag, a file the CLI opens, or the browser.",
    );
  }
  return m;
}
