import { concatBytes, fromHex, toHex0x } from "./bytes.js";
import type { LightBlockSource } from "./chain.js";
import type { RpcValidator, SignedHeader, ValidatorSet } from "./commit.js";
import type { StoreProof } from "./commitment.js";

/** Anything that can fetch a store proof. It is untrusted: the proof it returns is verified against a header. */
export interface ProofSource {
  storeProof(store: string, key: Uint8Array, height: number): Promise<StoreProof>;
  /**
   * Several storage words of one contract in ONE request (the EVM RPC's `eth_getProof`). Optional: a source without
   * it is read word by word. Each returned proof is still checked one by one against the same app hash.
   */
  evmStorageProofs?(
    address: string,
    slots: readonly Uint8Array[],
    height: number,
  ): Promise<StoreProof[]>;
}

export interface RpcOptions {
  /** CometBFT RPC base URL (from the network profile) */
  cometRpc: string;
  /** EVM JSON-RPC base URL (from the network profile): enables batched storage proofs */
  evmRpc?: string;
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
  const evmRpc = opts.evmRpc;
  return {
    ...(evmRpc
      ? {
          async evmStorageProofs(address: string, slots: readonly Uint8Array[], height: number) {
            const res = await doFetch(evmRpc, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                method: "eth_getProof",
                params: [address, slots.map(toHex0x), `0x${height.toString(16)}`],
              }),
            });
            if (!res.ok) throw new Error(`eth_getProof: HTTP ${res.status}`);
            const body = (await res.json()) as {
              result?: { storageProof?: { value: string; proof: string[] }[] };
              error?: { message?: string };
            };
            const sp = body.result?.storageProof;
            if (!sp) throw new Error(`eth_getProof: ${body.error?.message ?? "no result"}`);
            if (sp.length !== slots.length)
              throw new Error("eth_getProof: one proof per slot expected");
            const addr = fromHex(address);
            return sp.map((entry, i) =>
              storeProofFromEthGetProof(addr, slots[i] as Uint8Array, entry),
            );
          },
        }
      : {}),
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

/** A small cache of promises that forgets failures, so a retry asks again. */
function memo<K, V>(limit: number): (key: K, make: () => Promise<V>) => Promise<V> {
  const m = new Map<K, Promise<V>>();
  return (key, make) => {
    const hit = m.get(key);
    if (hit) return hit;
    const p = make();
    m.set(key, p);
    if (m.size > limit) m.delete(m.keys().next().value as K);
    p.catch(() => m.delete(key));
    return p;
  };
}

/**
 * A light block source over CometBFT's `/commit`, `/validators` and `/status` (read-only). Untrusted: verify it.
 * What a committed height says never changes (a header, its commit, its validator set), so those answers are kept for
 * the life of the source and asked once; the latest height is the exception, and is reused for `latestTtlMs`
 * (default one second) only, so a verification asks the node once and a later one asks again.
 */
export function rpcLightBlockSource(opts: RpcOptions & { latestTtlMs?: number }): LightBlockSource {
  const doFetch = opts.fetch ?? fetch;
  const ttl = opts.latestTtlMs ?? 1000;
  async function get<T>(path: string): Promise<T> {
    const res = await doFetch(`${opts.cometRpc}${path}`);
    if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
    const body = (await res.json()) as { result?: T; error?: { message?: string; data?: string } };
    if (!body.result)
      throw new Error(`${path}: ${body.error?.data ?? body.error?.message ?? "no result"}`);
    return body.result;
  }
  const headers = memo<number, SignedHeader>(512);
  const sets = memo<number, ValidatorSet>(512);
  let latest: { at: number; value: Promise<number> } | undefined;
  return {
    signedHeader: (height) =>
      headers(
        height,
        async () =>
          (await get<{ signed_header: SignedHeader }>(`/commit?height=${height}`)).signed_header,
      ),
    validatorSet: (height) =>
      sets(height, async (): Promise<ValidatorSet> => {
        const validators: RpcValidator[] = [];
        for (let page = 1; page <= 20; ++page) {
          const r = await get<{ validators: RpcValidator[]; total: string }>(
            `/validators?height=${height}&page=${page}&per_page=100`,
          );
          validators.push(...r.validators);
          if (validators.length >= Number(r.total)) return { validators };
        }
        throw new Error("validators: too many pages");
      }),
    latestHeight() {
      const now = Date.now();
      if (!latest || now - latest.at >= ttl) {
        const value = latestHeight(opts);
        latest = { at: now, value };
        value.catch(() => {
          if (latest?.value === value) latest = undefined;
        });
      }
      return (latest as { value: Promise<number> }).value;
    },
  };
}
