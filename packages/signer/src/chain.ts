import { fetchKemKey } from "@qorechain/qoreseal/network";
import { canonicalAccount, clearPqcStatusCache, fetchPqcStatus } from "@qorechain/sdk";
import { type Network, SignerError } from "./config.js";
import { fetchJson, safeFetch } from "./http.js";

export type FetchLike = typeof fetch;

/** A checksum-valid, lowercase qor1 address, or an error. Nothing else reaches a URL path. */
export function assertQorAddress(address: string): string {
  let canonical: string;
  try {
    canonical = canonicalAccount(address);
  } catch {
    throw new SignerError("INVALID_ARGUMENT", "not a valid qor1 address");
  }
  if (canonical !== address) {
    throw new SignerError("INVALID_ARGUMENT", "address must be the lowercase qor1 form");
  }
  return address;
}

export interface ChainState {
  pqc: { registered: boolean; publicKey?: Uint8Array };
  kem: {
    registered: boolean;
    publicKey?: Uint8Array /** height of the registration that published it (a replacement resets it) */;
    registeredHeight?: bigint;
  };
  /** null while the account does not exist on chain (never funded). */
  account: { accountNumber: bigint; sequence: bigint } | null;
  balanceUqor: bigint;
}

export function toBytes(v: string | Uint8Array | undefined): Uint8Array | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== "string") return v;
  const h = v.startsWith("0x") ? v.slice(2) : v;
  if (/^[0-9a-fA-F]+$/.test(h) && h.length % 2 === 0) {
    return Uint8Array.from(h.match(/../g) ?? [], (b) => Number.parseInt(b, 16));
  }
  return Uint8Array.from(Buffer.from(v, "base64"));
}

interface BaseAccountJson {
  account_number?: string;
  sequence?: string;
  base_account?: BaseAccountJson;
}

export async function readAccount(
  net: Network,
  address: string,
  f: FetchLike = safeFetch,
): Promise<ChainState["account"]> {
  assertQorAddress(address);
  const {
    status,
    json: body,
    text,
  } = await fetchJson(f, `${net.rest}/cosmos/auth/v1beta1/accounts/${encodeURIComponent(address)}`);
  if (status === 404 || (status === 400 && text.includes("not found"))) return null;
  if (status !== 200) {
    throw new SignerError(
      "NETWORK_UNAVAILABLE",
      `account lookup for ${address} gave HTTP ${status}`,
    );
  }
  const acc = (body as { account?: BaseAccountJson } | undefined)?.account;
  const base = acc?.base_account ?? acc;
  // Both numbers are decimal strings in the Cosmos JSON. Anything else (a hostile or broken gateway) is "unreadable",
  // never a raw SyntaxError from BigInt() and never a negative or fractional number we would sign with.
  const num = (v: unknown): bigint | undefined =>
    (typeof v === "string" || typeof v === "number") && /^\d{1,20}$/.test(String(v))
      ? BigInt(String(v))
      : undefined;
  const accountNumber = num(base?.account_number);
  const sequence = base?.sequence === undefined ? 0n : num(base.sequence);
  if (accountNumber === undefined || sequence === undefined) {
    throw new SignerError("NETWORK_UNAVAILABLE", `unreadable account response for ${address}`);
  }
  return { accountNumber, sequence };
}

export async function readBalance(
  net: Network,
  address: string,
  f: FetchLike = safeFetch,
): Promise<bigint> {
  assertQorAddress(address);
  const { status, json: body } = await fetchJson(
    f,
    `${net.rest}/cosmos/bank/v1beta1/balances/${encodeURIComponent(address)}/by_denom?denom=uqor`,
  );
  if (status !== 200) {
    throw new SignerError(
      "NETWORK_UNAVAILABLE",
      `balance lookup for ${address} gave HTTP ${status}`,
    );
  }
  const amount = (body as { balance?: { amount?: unknown } } | undefined)?.balance?.amount;
  if (typeof amount !== "string" || !/^\d+$/.test(amount)) {
    throw new SignerError("NETWORK_UNAVAILABLE", `unreadable balance response for ${address}`);
  }
  return BigInt(amount);
}

/** What the registry says about an account's keys: ML-DSA and KEM, each with its public key when registered. */
export type KeyState = Pick<ChainState, "pqc" | "kem">;

/** Registry keys only (no account or balance), for checking a card or answering the sponsor's `keysOf`. */
export async function readKeyState(
  net: Network,
  address: string,
  f: FetchLike = safeFetch,
): Promise<KeyState> {
  assertQorAddress(address);
  // The SDK caches registration answers; a fresh read is the whole point here.
  clearPqcStatusCache();
  const [pqc, kem] = await Promise.all([
    fetchPqcStatus({ rest: net.rest, address, fetch: f }),
    fetchKemKey({ rest: net.rest, address, fetch: f }),
  ]);
  return {
    pqc: { registered: pqc.registered, publicKey: toBytes(pqc.pubkey) },
    kem: kem.registered
      ? {
          registered: true,
          publicKey: kem.publicKey,
          ...(kem.registeredHeight !== undefined ? { registeredHeight: kem.registeredHeight } : {}),
        }
      : { registered: false },
  };
}

export async function readChainState(
  net: Network,
  address: string,
  f: FetchLike = safeFetch,
): Promise<ChainState> {
  const [keys, account, balanceUqor] = await Promise.all([
    readKeyState(net, address, f),
    readAccount(net, address, f),
    readBalance(net, address, f),
  ]);
  return { ...keys, account, balanceUqor };
}

/** What a fee grant lets the grantee do, as far as the signer cares. */
export interface FeeAllowance {
  /** uqor still spendable, or null when the allowance has no spend limit */
  spendLimitUqor: bigint | null;
  /** ISO time after which the grant is void, if any */
  expiration?: string;
  /** exact message type URLs the grant is restricted to (AllowedMsgAllowance), or null when unrestricted */
  allowedMessages: string[] | null;
}

/** Read a fee-grant allowance JSON (BasicAllowance, optionally wrapped in AllowedMsgAllowance). Pure. */
export function summariseAllowance(json: unknown): FeeAllowance | null {
  const top = (json as { allowance?: { allowance?: Record<string, unknown> } } | undefined)
    ?.allowance;
  let a = top?.allowance;
  if (!a || typeof a !== "object") return null;
  let allowed: string[] | null = null;
  const typeOf = (x: Record<string, unknown>) => String(x["@type"] ?? "");
  if (typeOf(a).endsWith("AllowedMsgAllowance")) {
    const msgs = a.allowed_messages;
    allowed = Array.isArray(msgs) ? msgs.map(String) : [];
    a = (a.allowance as Record<string, unknown> | undefined) ?? {};
  }
  const inner = a as {
    spend_limit?: Array<{ denom?: string; amount?: string }>;
    expiration?: string | null;
  };
  const limits = Array.isArray(inner.spend_limit)
    ? inner.spend_limit.filter((c) => c.denom === "uqor")
    : [];
  let spend: bigint | null = null;
  if (Array.isArray(inner.spend_limit) && inner.spend_limit.length > 0) {
    const amt = limits[0]?.amount;
    spend = typeof amt === "string" && /^\d+$/.test(amt) ? BigInt(amt) : 0n;
  }
  return {
    spendLimitUqor: spend,
    ...(typeof inner.expiration === "string" ? { expiration: inner.expiration } : {}),
    allowedMessages: allowed,
  };
}

/** The allowance `granter` gave `grantee`, or null when there is none (404). Any other failure is NETWORK_UNAVAILABLE. */
export async function readFeeAllowance(
  net: Network,
  granter: string,
  grantee: string,
  f: FetchLike = safeFetch,
): Promise<FeeAllowance | null> {
  assertQorAddress(granter);
  assertQorAddress(grantee);
  const { status, json, text } = await fetchJson(
    f,
    `${net.rest}/cosmos/feegrant/v1beta1/allowance/${granter}/${grantee}`,
  );
  if (
    status === 404 ||
    (status >= 400 && status < 500 && /not found|no allowance|fee-grant not found/i.test(text))
  ) {
    return null;
  }
  if (status !== 200) {
    throw new SignerError("NETWORK_UNAVAILABLE", `fee allowance lookup gave HTTP ${status}`);
  }
  const summary = summariseAllowance(json);
  if (!summary) throw new SignerError("NETWORK_UNAVAILABLE", "unreadable fee allowance response");
  return summary;
}

/**
 * Decide whether a grant can pay this tx's fee. Fails closed with a precise reason: no grant, expired, too small, or
 * restricted to message types this tx does not carry (the chain matches exact type URLs).
 */
export function assertAllowancePays(
  allowance: FeeAllowance | null,
  feeUqor: bigint,
  typeUrls: readonly string[],
  now: Date = new Date(),
): void {
  if (!allowance) {
    throw new SignerError(
      "NO_FEE_ALLOWANCE",
      "the fee granter has not granted this account an allowance",
    );
  }
  if (allowance.expiration && Date.parse(allowance.expiration) <= now.getTime()) {
    throw new SignerError(
      "FEE_ALLOWANCE_EXPIRED",
      `the fee allowance expired at ${allowance.expiration}`,
    );
  }
  if (allowance.spendLimitUqor !== null && allowance.spendLimitUqor < feeUqor) {
    throw new SignerError(
      "FEE_ALLOWANCE_TOO_SMALL",
      `the fee allowance (${allowance.spendLimitUqor} uqor) is below this transaction's fee (${feeUqor} uqor)`,
    );
  }
  if (allowance.allowedMessages) {
    const missing = typeUrls.filter((u) => !allowance.allowedMessages?.includes(u));
    if (missing.length > 0) {
      throw new SignerError(
        "FEE_ALLOWANCE_MESSAGE_NOT_ALLOWED",
        `the fee allowance does not cover ${missing.join(", ")} (it matches exact type URLs; allowed: ${allowance.allowedMessages.join(", ")})`,
      );
    }
  }
}
