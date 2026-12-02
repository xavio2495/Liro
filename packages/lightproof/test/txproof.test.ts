import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import {
  bytesToHex,
  confirmRotation,
  decodeTxMessages,
  type ExecTxResult,
  fromHex,
  headerHash,
  nativeCommitVerifier,
  ROTATE_PQC_KEY_TYPE_URL,
  type RpcHeader,
  type RpcValidator,
  type SignedHeader,
  TrustedHeaderChain,
  TxProofError,
  type TxSource,
  timeMs,
  verifyTxInclusion,
} from "../src/index.js";
import { clone } from "./headers-support.js";

const here = dirname(fileURLToPath(import.meta.url));

interface Fixture {
  chainId: string;
  height: number;
  txs: string[];
  header: RpcHeader;
  txsResults: { code: number; data: string | null; gas_wanted: string; gas_used: string }[];
  nextSignedHeader: SignedHeader;
  nextValidators: RpcValidator[];
  nextNextValidators: RpcValidator[];
}
const fx: Fixture = JSON.parse(readFileSync(join(here, "fixtures", "rotation-tx.json"), "utf8"));
const b64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

const ROTATION_TX = fromHex("9E9A9C78D4D6C7C6667E23CA737C2BB8A0B0FF771AA8FD4DE469B9569B539249");
const OTHER_TX = fromHex("B217F20511D772B950E885661B93FD3892C29AE56052D4EC790CC0A0B0F64696");
const ACCOUNT = "qor1g4rwy79jnqh7wt5sfskt4kdqxgx52ssaf6cllw";
const H = fx.height;

function source(over: { txs?: Uint8Array[]; results?: ExecTxResult[] } = {}): TxSource {
  return {
    blockTxs: async () => over.txs ?? fx.txs.map(b64),
    blockResults: async () =>
      over.results ??
      fx.txsResults.map((r) => ({
        code: r.code,
        data: r.data ? b64(r.data) : new Uint8Array(0),
        gasWanted: BigInt(r.gas_wanted),
        gasUsed: BigInt(r.gas_used),
      })),
  };
}

/** a chain pinned at H + 1: the header of H is reached backwards, by the block it commits to */
function chain(over: { header?: RpcHeader; next?: SignedHeader } = {}): TrustedHeaderChain {
  const next = over.next ?? fx.nextSignedHeader;
  return new TrustedHeaderChain({
    checkpoint: {
      chainId: fx.chainId,
      height: H + 1,
      hash: bytesToHex(headerHash(fx.nextSignedHeader.header)),
    },
    verifier: nativeCommitVerifier,
    source: {
      signedHeader: async (h) => {
        if (h === H + 1) return clone(next);
        if (h === H) return { header: clone(over.header ?? fx.header), commit: next.commit };
        throw new Error(`not captured: ${h}`);
      },
      validatorSet: async (h) => ({
        validators: clone(h === H + 1 ? fx.nextValidators : fx.nextNextValidators),
      }),
      latestHeight: async () => H + 1,
    },
    now: () => timeMs(next.header.time) + 60_000,
  });
}

describe("a transaction proven from verified headers, on a real diana rotation", () => {
  it("the data hash and the results hash recompute from the block's real transactions and results", async () => {
    const f = await verifyTxInclusion({
      headers: chain(),
      source: source(),
      txHash: ROTATION_TX,
      height: H,
    });
    expect(f.index).toBe(1);
    expect(f.code).toBe(0);
    expect(f.gasUsed).toBe(460144n);
    expect(f.messages.map((m) => m.typeUrl)).toEqual([ROTATE_PQC_KEY_TYPE_URL]);
  });

  it("the other transaction of the block is proven too: a bank send", async () => {
    const f = await verifyTxInclusion({
      headers: chain(),
      source: source(),
      txHash: OTHER_TX,
      height: H,
    });
    expect(f.index).toBe(0);
    expect(f.messages[0]?.typeUrl).toBe("/cosmos.bank.v1beta1.MsgSend");
  });

  it("confirms the rotation for the account that sent it, with the two public keys and two signatures it carries", async () => {
    const r = await confirmRotation({
      headers: chain(),
      source: source(),
      txHash: ROTATION_TX,
      height: H,
      expectedAccount: ACCOUNT,
    });
    expect(r.account).toBe(ACCOUNT);
    expect(r.fields.map((f) => f.length)).toEqual([2592, 2592, 4627, 4627]);
  });

  it("refuses another account, a transaction that is not a rotation, and one that is not in the block", async () => {
    const base = { headers: chain(), source: source(), height: H };
    await expect(
      confirmRotation({ ...base, txHash: ROTATION_TX, expectedAccount: "qor1other" }),
    ).rejects.toMatchObject({ code: "WRONG_ACCOUNT" });
    await expect(
      confirmRotation({ ...base, txHash: OTHER_TX, expectedAccount: ACCOUNT }),
    ).rejects.toMatchObject({ code: "NOT_A_ROTATION" });
    await expect(
      verifyTxInclusion({ ...base, txHash: sha256(new Uint8Array(3)) }),
    ).rejects.toMatchObject({ code: "NOT_IN_BLOCK" });
  });

  it("a transaction that failed is not a confirmed rotation", async () => {
    const results = (await source().blockResults(H)).map((r, i) =>
      i === 1 ? { ...r, code: 5 } : r,
    );
    // a failed result changes the results hash, so the proof refuses it as a forged result list...
    await expect(
      confirmRotation({
        headers: chain(),
        source: source({ results }),
        txHash: ROTATION_TX,
        height: H,
        expectedAccount: ACCOUNT,
      }),
    ).rejects.toMatchObject({ code: "RESULTS_HASH" });
  });

  it("refuses transactions or results that the headers do not commit to", async () => {
    const txs = fx.txs.map(b64);
    const forged = txs.map((t) => new Uint8Array(t));
    (forged[1] as Uint8Array)[100] = ((forged[1] as Uint8Array)[100] as number) ^ 1;
    await expect(
      verifyTxInclusion({
        headers: chain(),
        source: source({ txs: forged }),
        txHash: sha256(forged[1] as Uint8Array),
        height: H,
      }),
    ).rejects.toMatchObject({ code: "DATA_HASH" });
    await expect(
      verifyTxInclusion({
        headers: chain(),
        source: source({ txs: [txs[0] as Uint8Array] }),
        txHash: ROTATION_TX,
        height: H,
      }),
    ).rejects.toThrow(TxProofError);
    const results = await source().blockResults(H);
    await expect(
      verifyTxInclusion({
        headers: chain(),
        source: source({ results: [results[0] as ExecTxResult] }),
        txHash: ROTATION_TX,
        height: H,
      }),
    ).rejects.toMatchObject({ code: "RESULTS_HASH" });
    const gas = results.map((r, i) => (i === 0 ? { ...r, gasUsed: r.gasUsed + 1n } : r));
    await expect(
      verifyTxInclusion({
        headers: chain(),
        source: source({ results: gas }),
        txHash: ROTATION_TX,
        height: H,
      }),
    ).rejects.toMatchObject({ code: "RESULTS_HASH" });
  });

  it("a header whose data hash was changed is not reachable: the hash chain breaks", async () => {
    const lying = clone(fx.header);
    lying.data_hash = "AA".repeat(32);
    await expect(
      verifyTxInclusion({
        headers: chain({ header: lying }),
        source: source(),
        txHash: ROTATION_TX,
        height: H,
      }),
    ).rejects.toThrow();
  });

  it("decodes the messages of a transaction and refuses one without a body", () => {
    expect(decodeTxMessages(b64(fx.txs[1] as string))[0]?.typeUrl).toBe(ROTATE_PQC_KEY_TYPE_URL);
    expect(() => decodeTxMessages(new Uint8Array(0))).toThrow(TxProofError);
  });
});
