// The ML-DSA public key an account has registered on chain, read through the chain's REST gateway (the same call the signer
// uses). A key that is not registered, or that does not look like an ML-DSA-87 key, is "none": the directory then refuses.
import { clearPqcStatusCache, fetchPqcStatus } from "@qorechain/sdk";
import type { AccountKeys } from "./directory.js";

const ML_DSA_87_PUBLIC_KEY_LENGTH = 2592;

function toBytes(v: string | Uint8Array | undefined): Uint8Array | null {
  if (v === undefined) return null;
  if (typeof v !== "string") return v;
  const h = v.startsWith("0x") ? v.slice(2) : v;
  if (/^[0-9a-fA-F]+$/.test(h) && h.length % 2 === 0) return new Uint8Array(Buffer.from(h, "hex"));
  return new Uint8Array(Buffer.from(v, "base64"));
}

export function restAccountKeys(rest: string, f: typeof fetch = fetch): AccountKeys {
  return {
    async accountKey(account) {
      clearPqcStatusCache(); // a fresh read: a key that was just rotated must not be answered from the SDK's cache
      const s = await fetchPqcStatus({ rest, address: account, fetch: f });
      if (!s.registered) return null;
      const key = toBytes(s.pubkey);
      return key && key.length === ML_DSA_87_PUBLIC_KEY_LENGTH ? key : null;
    },
  };
}
