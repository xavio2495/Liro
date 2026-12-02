/**
 * Proving that a transaction is in a block and succeeded, from verified headers alone.
 *
 *  - The header of height H commits the block's transactions: `data_hash` is the merkle root of their SHA-256 hashes.
 *  - The header of height H + 1 commits their RESULTS: `last_results_hash` is the merkle root of each result's
 *    deterministic part (code, data, gas wanted, gas used). Events are not in it.
 * The node supplies the block's transactions and results (untrusted); this recomputes both roots and compares them with
 * the verified headers, then reads the transaction's index, its result code, and the messages inside it.
 *
 * Limit: the headers come from a `HeaderSource`. A `TrustedHeaderChain` reaches heights BELOW its newest trusted header
 * only by the hash chain, one block at a time (`maxBackwardSteps`, 20,000 blocks by default, about eight hours on
 * diana), so a transaction far older than the pinned checkpoint cannot be proven this way and the call refuses.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesEqual, bytesToHex } from "./bytes.js";
import { deterministicResultBytes, merkleRoot } from "./cometbft.js";
import type { HeaderSource } from "./header.js";
import { fields } from "./protobuf.js";
import type { RpcOptions } from "./source.js";

export class TxProofError extends Error {
  constructor(
    readonly code:
      | "NOT_IN_BLOCK"
      | "DATA_HASH"
      | "RESULTS_HASH"
      | "FAILED_TX"
      | "NOT_A_ROTATION"
      | "WRONG_ACCOUNT"
      | "MALFORMED"
      | "SOURCE",
    message: string,
  ) {
    super(`tx proof: ${message}`);
    this.name = "TxProofError";
  }
}

export interface ExecTxResult {
  code: number;
  data: Uint8Array;
  gasWanted: bigint;
  gasUsed: bigint;
}

/** Where a block's transactions and results come from. Untrusted. */
export interface TxSource {
  blockTxs(height: number): Promise<Uint8Array[]>;
  blockResults(height: number): Promise<ExecTxResult[]>;
}

function b64(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

/** A tx source over CometBFT's `/block` and `/block_results` (read-only). */
export function rpcTxSource(opts: RpcOptions): TxSource {
  const doFetch = opts.fetch ?? fetch;
  async function get<T>(path: string): Promise<T> {
    const res = await doFetch(`${opts.cometRpc}${path}`);
    if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
    const body = (await res.json()) as { result?: T; error?: { message?: string; data?: string } };
    if (!body.result)
      throw new Error(`${path}: ${body.error?.data ?? body.error?.message ?? "no result"}`);
    return body.result;
  }
  return {
    async blockTxs(height) {
      const r = await get<{ block: { data: { txs: string[] | null } } }>(`/block?height=${height}`);
      return (r.block.data.txs ?? []).map(b64);
    },
    async blockResults(height) {
      const r = await get<{
        txs_results:
          | { code?: number; data?: string | null; gas_wanted?: string; gas_used?: string }[]
          | null;
      }>(`/block_results?height=${height}`);
      return (r.txs_results ?? []).map((x) => ({
        code: x.code ?? 0,
        data: x.data ? b64(x.data) : new Uint8Array(0),
        gasWanted: BigInt(x.gas_wanted ?? "0"),
        gasUsed: BigInt(x.gas_used ?? "0"),
      }));
    },
  };
}

export interface DecodedMessage {
  typeUrl: string;
  value: Uint8Array;
}

/** The messages of a Cosmos transaction (TxRaw, then TxBody, then each Any). */
export function decodeTxMessages(raw: Uint8Array): DecodedMessage[] {
  let body: Uint8Array | undefined;
  for (const f of fields(raw)) if (f.num === 1 && f.wire === 2) body = f.value;
  if (!body) throw new TxProofError("MALFORMED", "a transaction without a body");
  const out: DecodedMessage[] = [];
  for (const f of fields(body)) {
    if (f.num !== 1 || f.wire !== 2) continue;
    let typeUrl = "";
    let value: Uint8Array = new Uint8Array(0);
    for (const g of fields(f.value)) {
      if (g.wire !== 2) continue;
      if (g.num === 1) typeUrl = new TextDecoder().decode(g.value);
      else if (g.num === 2) value = g.value;
    }
    out.push({ typeUrl, value });
  }
  return out;
}

export interface TxFacts {
  txHash: Uint8Array;
  height: number;
  index: number;
  /** the result code of the transaction; 0 is success */
  code: number;
  gasUsed: bigint;
  messages: DecodedMessage[];
}

export interface TxInclusionRequest {
  headers: HeaderSource;
  source: TxSource;
  txHash: Uint8Array;
  height: number;
}

/** The transaction is in block `height` (its data hash) and this is its result (the next header's results hash). */
export async function verifyTxInclusion(r: TxInclusionRequest): Promise<TxFacts> {
  const h = await r.headers.headerAt(r.height);
  const next = await r.headers.headerAt(r.height + 1);
  if (!h.dataHash || !next.lastResultsHash)
    throw new TxProofError("MALFORMED", "the header source gives no data or results hash");
  let txs: Uint8Array[];
  let results: ExecTxResult[];
  try {
    [txs, results] = await Promise.all([
      r.source.blockTxs(r.height),
      r.source.blockResults(r.height),
    ]);
  } catch (e) {
    throw new TxProofError("SOURCE", `cannot fetch block ${r.height}: ${String(e)}`);
  }
  const hashes = txs.map((t) => sha256(t));
  if (!bytesEqual(merkleRoot(hashes), h.dataHash)) {
    throw new TxProofError("DATA_HASH", "the transactions do not hash to the header's data hash");
  }
  if (results.length !== txs.length)
    throw new TxProofError("RESULTS_HASH", "a different number of results than transactions");
  if (!bytesEqual(merkleRoot(results.map(deterministicResultBytes)), next.lastResultsHash)) {
    throw new TxProofError(
      "RESULTS_HASH",
      "the results do not hash to the next header's results hash",
    );
  }
  const index = hashes.findIndex((x) => bytesEqual(x, r.txHash));
  if (index < 0)
    throw new TxProofError(
      "NOT_IN_BLOCK",
      `transaction ${bytesToHex(r.txHash)} is not in block ${r.height}`,
    );
  const result = results[index] as ExecTxResult;
  return {
    txHash: r.txHash,
    height: r.height,
    index,
    code: result.code,
    gasUsed: result.gasUsed,
    messages: decodeTxMessages(txs[index] as Uint8Array),
  };
}

export const ROTATE_PQC_KEY_TYPE_URL = "/qorechain.pqc.v1.MsgRotatePQCKey";

export interface RotationFacts {
  txHash: Uint8Array;
  height: number;
  /** the account the message names (field 1), a bech32 string */
  account: string;
  /**
   * The byte-string fields of the message, in order (the old and new ML-DSA public keys, then the two signatures,
   * as sent). The caller matches the certificate's new key against these.
   */
  fields: Uint8Array[];
}

/**
 * The chain confirms that this transaction is a successful MsgRotatePQCKey for `expectedAccount` (a `qor1…` string),
 * in block `height`. Throws a TxProofError otherwise; a failed transaction is not a rotation.
 */
export async function confirmRotation(
  r: TxInclusionRequest & { expectedAccount: string },
): Promise<RotationFacts> {
  const t = await verifyTxInclusion(r);
  if (t.code !== 0)
    throw new TxProofError("FAILED_TX", `the transaction failed with code ${t.code}`);
  const msg = t.messages.find((m) => m.typeUrl === ROTATE_PQC_KEY_TYPE_URL);
  if (!msg) throw new TxProofError("NOT_A_ROTATION", "the transaction holds no MsgRotatePQCKey");
  let account = "";
  const rest: Uint8Array[] = [];
  for (const f of fields(msg.value)) {
    if (f.wire !== 2) continue;
    if (f.num === 1) account = new TextDecoder().decode(f.value);
    else rest.push(f.value);
  }
  if (account !== r.expectedAccount)
    throw new TxProofError("WRONG_ACCOUNT", "the rotation is for another account");
  return { txHash: r.txHash, height: r.height, account, fields: rest };
}
