import { isCanonicalQorAddress } from "@liro/envelope";

export interface OnChainKeys {
  /** ML-DSA-87 public key (2592 bytes), if registered. */
  mldsa?: Uint8Array;
  /** ML-KEM-1024 encapsulation key (1568 bytes), if registered. */
  kem?: Uint8Array;
}

export interface KeyReader {
  /** Resolves with whatever is registered (possibly nothing). THROWS on a transport/HTTP error: that is never "not registered". */
  get(address: string): Promise<OnChainKeys>;
}

const MLDSA87_PK = 2592;
const MLKEM1024_PK = 1568;

function fromBase64(b64: string, len: number, what: string): Uint8Array {
  let bin: string;
  try {
    bin = atob(b64);
  } catch {
    throw new Error(`${what}: registry returned invalid base64`);
  }
  if (bin.length !== len)
    throw new Error(`${what}: expected ${len} bytes, registry returned ${bin.length}`);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function getJson(f: typeof fetch, url: string): Promise<unknown> {
  const res = await f(url, { redirect: "error" });
  if (!res.ok) throw new Error(`GET ${url} -> HTTP ${res.status}`);
  return res.json();
}

/** Public chain registry over REST (CORS is open on the diana gateway): /qorechain/pqc/v1/account/{addr} and /kem/{addr}. */
export function restKeyReader(rest: string, f: typeof fetch = fetch): KeyReader {
  const base = rest.replace(/\/+$/, "");
  return {
    async get(address) {
      if (!isCanonicalQorAddress(address)) throw new Error("not a canonical qor1 address");
      const [acc, kem] = await Promise.all([
        getJson(f, `${base}/qorechain/pqc/v1/account/${address}`),
        getJson(f, `${base}/qorechain/pqc/v1/kem/${address}`),
      ]);
      const a = acc as { found?: boolean; account?: { public_key?: string } };
      const k = kem as { found?: boolean; key?: { public_key?: string } };
      if (typeof a.found !== "boolean" || typeof k.found !== "boolean") {
        throw new Error("registry answer has no `found` flag");
      }
      const out: OnChainKeys = {};
      if (a.found) {
        if (!a.account?.public_key) throw new Error("ML-DSA entry has no public_key");
        out.mldsa = fromBase64(a.account.public_key, MLDSA87_PK, "ML-DSA key");
      }
      if (k.found) {
        if (!k.key?.public_key) throw new Error("KEM entry has no public_key");
        out.kem = fromBase64(k.key.public_key, MLKEM1024_PK, "ML-KEM key");
      }
      return out;
    },
  };
}
