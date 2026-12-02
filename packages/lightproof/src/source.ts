import { concatBytes, fromHex, toHex0x } from "./bytes.js";
import type { StoreProof } from "./commitment.js";

/** Anything that can fetch a store proof. It is untrusted: the proof it returns is verified against a header. */
export interface ProofSource {
  storeProof(store: string, key: Uint8Array, height: number): Promise<StoreProof>;
}

export interface RpcOptions {
  /** CometBFT RPC base URL, e.g. https://rpc-testnet.qore.host */
  cometRpc: string;
  fetch?: typeof fetch;
}

function b64(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

interface AbciResponse {
  result?: {
    response?: {
      code?: number;
      log?: string;
      value?: string | null;
      proofOps?: { ops?: { type: string; key: string; data: string }[] } | null;
    };
  };
  error?: { message?: string; data?: string };
}

/** A proof source over CometBFT's `abci_query` with `prove=true` (read-only). */
export function rpcProofSource(opts: RpcOptions): ProofSource {
  const doFetch = opts.fetch ?? fetch;
  return {
    async storeProof(store, key, height) {
      const q = new URLSearchParams({
        path: `"/store/${store}/key"`,
        data: toHex0x(key),
        height: String(height),
        prove: "true",
      });
      const res = await doFetch(`${opts.cometRpc}/abci_query?${q.toString()}`);
      if (!res.ok) throw new Error(`abci_query: HTTP ${res.status}`);
      const body = (await res.json()) as AbciResponse;
      const r = body.result?.response;
      if (!r)
        throw new Error(`abci_query: ${body.error?.data ?? body.error?.message ?? "no response"}`);
      if ((r.code ?? 0) !== 0) throw new Error(`abci_query: code ${r.code}: ${r.log ?? ""}`);
      const ops = r.proofOps?.ops;
      if (!ops || ops.length !== 2) throw new Error("abci_query: expected two proof operations");
      const [first, second] = ops as [(typeof ops)[number], (typeof ops)[number]];
      if (first.type !== "ics23:iavl" || second.type !== "ics23:simple") {
        throw new Error("abci_query: unexpected proof operation types");
      }
      const value = r.value ? b64(r.value) : null;
      return { store, key, value, proofs: [b64(first.data), b64(second.data)] };
    },
  };
}

/** The latest committed height a node reports (read-only). */
export async function latestHeight(opts: RpcOptions): Promise<number> {
  const doFetch = opts.fetch ?? fetch;
  const res = await doFetch(`${opts.cometRpc}/status`);
  if (!res.ok) throw new Error(`status: HTTP ${res.status}`);
  const body = (await res.json()) as { result?: { sync_info?: { latest_block_height?: string } } };
  const h = Number(body.result?.sync_info?.latest_block_height);
  if (!Number.isSafeInteger(h)) throw new Error("status: no height");
  return h;
}

/** `eth_getProof` returns the same two proofs for a storage slot; this turns its answer into a StoreProof. */
export function storeProofFromEthGetProof(
  address20: Uint8Array,
  slot: Uint8Array,
  entry: { value: string; proof: string[] },
): StoreProof {
  const [first, second] = entry.proof;
  if (entry.proof.length !== 2 || first === undefined || second === undefined) {
    throw new Error("eth_getProof: expected two proofs per slot");
  }
  const key = concatBytes(Uint8Array.of(0x02), address20, slot);
  const v = fromHex(entry.value.length % 2 === 0 ? entry.value : `0x0${entry.value.slice(2)}`);
  const isZero = v.every((x) => x === 0);
  return {
    store: "evm",
    key,
    value: isZero ? null : concatBytes(new Uint8Array(32 - v.length), v),
    proofs: [fromHex(first), fromHex(second)],
  };
}
