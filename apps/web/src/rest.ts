import {
  isCanonicalQorAddress,
  type KeyReader,
  type OnChainKeys,
  policyFetch,
} from "@liro/envelope";

export type { KeyReader, OnChainKeys };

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

const EXPECTED_NETWORK = "qorechain-diana";

/** Public chain registry over REST (CORS is open on the diana gateway): /qorechain/pqc/v1/account/{addr} and /kem/{addr}. */
// The default fetch is the shared network policy: 15 s timeout, two retries on 429/5xx, no redirects.
export function restKeyReader(rest: string, f: typeof fetch = policyFetch()): KeyReader {
  const base = rest.replace(/\/+$/, "");
  // The gateway must say it is diana before any key it serves is believed; a failed check is retried, never cached.
  let network: Promise<void> | undefined;
  const ensureNetwork = (): Promise<void> => {
    if (!network) {
      const mine: Promise<void> = getJson(
        f,
        `${base}/cosmos/base/tendermint/v1beta1/node_info`,
      ).then((j) => {
        const n = (j as { default_node_info?: { network?: string } }).default_node_info?.network;
        if (n !== EXPECTED_NETWORK) {
          throw new Error(`REST gateway reports network "${n}", not ${EXPECTED_NETWORK}`);
        }
      });
      mine.catch(() => {
        if (network === mine) network = undefined;
      });
      network = mine;
    }
    return network;
  };
  return {
    async get(address) {
      if (!isCanonicalQorAddress(address)) throw new Error("not a canonical qor1 address");
      await ensureNetwork();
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
