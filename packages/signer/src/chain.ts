import { fetchKemKey } from "@qorechain/qoreseal/network";
import { clearPqcStatusCache, fetchPqcStatus } from "@qorechain/sdk";
import { type Network, SignerError } from "./config.js";

export type FetchLike = typeof fetch;

export interface ChainState {
  pqc: { registered: boolean; publicKey?: Uint8Array };
  kem: { registered: boolean; publicKey?: Uint8Array };
  /** null while the account does not exist on chain (never funded). */
  account: { accountNumber: bigint; sequence: bigint } | null;
  balanceUqor: bigint;
}

function toBytes(v: string | Uint8Array | undefined): Uint8Array | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== "string") return v;
  const h = v.startsWith("0x") ? v.slice(2) : v;
  if (/^[0-9a-fA-F]+$/.test(h) && h.length % 2 === 0) {
    return Uint8Array.from(h.match(/../g) ?? [], (b) => Number.parseInt(b, 16));
  }
  return Uint8Array.from(Buffer.from(v, "base64"));
}

async function getJson(f: FetchLike, url: string): Promise<{ status: number; body: unknown }> {
  let res: Response;
  try {
    res = await f(url, { headers: { "user-agent": "liro-signer" } });
  } catch (err) {
    throw new SignerError("NETWORK_UNAVAILABLE", `GET ${url} failed: ${String(err)}`);
  }
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    // leave null
  }
  return { status: res.status, body };
}

interface BaseAccountJson {
  account_number?: string;
  sequence?: string;
  base_account?: BaseAccountJson;
}

export async function readAccount(
  net: Network,
  address: string,
  f: FetchLike = fetch,
): Promise<ChainState["account"]> {
  const { status, body } = await getJson(f, `${net.rest}/cosmos/auth/v1beta1/accounts/${address}`);
  if (status === 404 || (status === 400 && JSON.stringify(body).includes("not found"))) return null;
  if (status !== 200) {
    throw new SignerError(
      "NETWORK_UNAVAILABLE",
      `account lookup for ${address} gave HTTP ${status}`,
    );
  }
  const acc = (body as { account?: BaseAccountJson }).account;
  const base = acc?.base_account ?? acc;
  if (!base || base.account_number === undefined) {
    throw new SignerError("NETWORK_UNAVAILABLE", `unreadable account response for ${address}`);
  }
  return { accountNumber: BigInt(base.account_number), sequence: BigInt(base.sequence ?? "0") };
}

export async function readBalance(
  net: Network,
  address: string,
  f: FetchLike = fetch,
): Promise<bigint> {
  const { status, body } = await getJson(
    f,
    `${net.rest}/cosmos/bank/v1beta1/balances/${address}/by_denom?denom=uqor`,
  );
  if (status !== 200) {
    throw new SignerError(
      "NETWORK_UNAVAILABLE",
      `balance lookup for ${address} gave HTTP ${status}`,
    );
  }
  const amount = (body as { balance?: { amount?: string } }).balance?.amount;
  return BigInt(amount ?? "0");
}

export async function readChainState(
  net: Network,
  address: string,
  f: FetchLike = fetch,
): Promise<ChainState> {
  // The SDK caches registration answers; a fresh read is the whole point here.
  clearPqcStatusCache();
  const [pqc, kem, account, balanceUqor] = await Promise.all([
    fetchPqcStatus({ rest: net.rest, address, fetch: f }),
    fetchKemKey({ rest: net.rest, address, fetch: f }),
    readAccount(net, address, f),
    readBalance(net, address, f),
  ]);
  return {
    pqc: { registered: pqc.registered, publicKey: toBytes(pqc.pubkey) },
    kem: kem.registered ? { registered: true, publicKey: kem.publicKey } : { registered: false },
    account,
    balanceUqor,
  };
}
