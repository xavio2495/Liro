// The ML-DSA public key an account has registered on chain, from the chain's REST API (`/qorechain/pqc/v1/account/{address}`:
// `found`, and `account.public_key` as base64). A key that is not registered, or that is not an ML-DSA-87 key, is `null`.
// A read that cannot be made throws: the caller treats the chain as unavailable and decides nothing.
const ML_DSA_87_PUBLIC_KEY_LENGTH = 2592;
const MAX_BODY_BYTES = 64 * 1024;

export type AccountKey = (account: string) => Promise<Uint8Array | null>;

export function restAccountKey(rest: string, f: typeof fetch = fetch): AccountKey {
  return async (account) => {
    if (!/^[a-z0-9]{1,16}1[02-9ac-hj-np-z]{10,90}$/.test(account)) return null; // not a bech32 address: no request at all
    const res = await f(`${rest.replace(/\/+$/, "")}/qorechain/pqc/v1/account/${account}`, {
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    if (res.status >= 500 || res.status === 429) throw new Error("the chain could not be asked");
    if (!res.ok) return null;
    const text = await res.text();
    if (text.length > MAX_BODY_BYTES) throw new Error("the chain's answer is too large");
    let j: { found?: unknown; account?: { public_key?: unknown } };
    try {
      j = JSON.parse(text);
    } catch {
      throw new Error("the chain's answer is not JSON");
    }
    if (typeof j.found !== "boolean") throw new Error("the chain's answer has no found flag");
    if (!j.found || typeof j.account?.public_key !== "string") return null;
    const key = new Uint8Array(Buffer.from(j.account.public_key, "base64"));
    return key.length === ML_DSA_87_PUBLIC_KEY_LENGTH ? key : null;
  };
}
