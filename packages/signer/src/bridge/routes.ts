import type { v2 } from "@liro/envelope";
import { type Network, SignerError } from "../config.js";
import type { Identity } from "../keys.js";
import type { KeystoreSession } from "../keystore/session.js";
import { unb64u } from "./crypto.js";
import type { EscrowContext } from "./escrow-chain.js";
import type { SealStore, SignedStore } from "./seal-store.js";
import type { BridgeUi } from "./server.js";

/**
 * Key-using endpoints (SPEC-BRIDGE §6). A route declares the exact fields it accepts (anything else is UNKNOWN_FIELD) and
 * runs with a context whose `confirm` is the ONLY way to a signature: it asks in the terminal with lines the route derived
 * from the bytes it is about to sign, and after a yes it re-checks that the session and the keystore are still alive. A
 * route signs only after `confirm`, and signs the very bytes the confirmation described.
 */
/** What the envelope's verifier needs about the chain (SPEC-BRIDGE §6.5): one reader, signer-key lookup, the pinned contract. */
export interface ChainContext {
  reader: v2.ChainReaderV2;
  keys: v2.SignerKeysV2;
  contract: {
    address: Uint8Array;
    codeHash: string | null;
    pinnedCodeHashes: readonly string[];
    codeHashError?: string;
  };
  expected: { chainId: string; evmChainId: number; appId: string; purpose: string };
  /** When each leaf was revoked (0 = not revoked), read from the contract; absent when the reader cannot */
  revokedAt?: (room: Uint8Array, doc: Uint8Array, leaves: Uint8Array[]) => Promise<bigint[]>;
}

export interface RouteCtx {
  path: string;
  origin: string;
  now: () => Date;
  ks: KeystoreSession;
  id: Identity;
  ui: BridgeUi;
  /** The chain this bridge verifies against; throws NOT_CONFIGURED when no V2 contract is configured. */
  chain(): Promise<ChainContext>;
  /** The escrow behind paid access, identity verified; throws PAYMENTS_NOT_AVAILABLE when the network has none. */
  escrow(): Promise<EscrowContext>;
  /** The session this request belongs to, and whether a given session id is still open. */
  sessionId: string;
  sessionAlive(id: string): boolean;
  /** Seal states opened by `seal/begin` and waiting for `seal/finish` (wiped on lock, session end and expiry). */
  seals: SealStore;
  /** The manifests this bridge signed in this run (what `anchor` may publish). */
  signed: SignedStore;
  /** Origins of vaults this bridge may enrol (`--vault-origin`, exact); empty = none. */
  vaultOrigins?: readonly string[];
  /** The network profile this bridge serves (endpoints, chain ids); throws NOT_CONFIGURED when none was given. */
  net(): Network;
  /** Seal a secret result for the page: AES-GCM under this message's key, bound to this path, sequence and request MAC. */
  sealResult(plaintext: Uint8Array): string;
  /** Ask in the terminal. Resolves on a yes; throws CONFIRM_REFUSED on a no or no answer, LOCKED if the bridge locked meanwhile. */
  confirm(op: { title: string; lines: string[]; typeCount?: number }): Promise<void>;
}

export interface KeyRoute {
  fields: readonly string[];
  run(ctx: RouteCtx, body: Record<string, unknown>): Promise<unknown>;
}

const bad = (m: string) => new SignerError("BAD_PARAMS", m);

export function reqBytes(b: Record<string, unknown>, name: string, len?: number): Uint8Array {
  if (b[name] === undefined) throw bad(`${name} is required`);
  try {
    return unb64u(b[name], len);
  } catch {
    throw bad(`${name} is not valid base64url${len ? ` of ${len} bytes` : ""}`);
  }
}

export function optBytes(
  b: Record<string, unknown>,
  name: string,
  len?: number,
): Uint8Array | undefined {
  return b[name] === undefined ? undefined : reqBytes(b, name, len);
}

export function reqString(b: Record<string, unknown>, name: string, max = 256): string {
  const v = b[name];
  if (typeof v !== "string" || v.length > max)
    throw bad(`${name} must be a string of at most ${max} characters`);
  return v;
}

/** A whole number that may exceed 2^53 travels as a decimal string (T8). */
export function reqBigint(b: Record<string, unknown>, name: string): bigint {
  const v = b[name];
  if (typeof v !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(v))
    throw bad(`${name} must be a decimal string`);
  return BigInt(v);
}

export function reqInt(b: Record<string, unknown>, name: string, min: number, max: number): number {
  const v = b[name];
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) {
    throw bad(`${name} must be a whole number from ${min} to ${max}`);
  }
  return v;
}

export function reqStringList(
  b: Record<string, unknown>,
  name: string,
  maxItems: number,
  maxLen = 64,
): string[] {
  const v = b[name];
  if (
    !Array.isArray(v) ||
    v.length > maxItems ||
    v.some((x) => typeof x !== "string" || x.length > maxLen)
  ) {
    throw bad(`${name} must be a list of at most ${maxItems} short strings`);
  }
  return v as string[];
}
