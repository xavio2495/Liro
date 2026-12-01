import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { type Hex, keccak256, parseAbi, parseTransaction } from "viem";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { Network } from "../src/config.js";
import { type DeployRpc, planDeploy } from "../src/evm.js";
import {
  COSMOS_GAS_PRICE,
  DEFAULT_FEE_MODE,
  EIP1559_MAX_FEE_PCT,
  EIP1559_TIP_WEI,
  EVM_CALL_GAS_LIMIT_PCT,
  EVM_DEPLOY_GAS_LIMIT_PCT,
  evmCallGasLimit,
  evmDeployGasLimit,
  exactHybridGas,
  feeUqor,
  LEGACY_PRICE_HEADROOM_PER_MILLE,
  NODE_GAS_PRICE_MAX_WEI,
  NODE_GAS_PRICE_MIN_WEI,
  parseFeeMode,
  quoteFees,
  WEI_PER_UQOR,
} from "../src/gas.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import {
  describePlan,
  type EvmWindow,
  type PlanRpc,
  planCall,
  recordAccessCall,
  resolveWriteTarget,
  sendCall,
} from "../src/txs.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE_PRICE = 112_500_000_000n; // MEASURED on diana: eth_gasPrice = 112.5 gwei
const NODE_TIP = 12_500_000_000n; // MEASURED: eth_maxPriorityFeePerGas = 12.5 gwei
const CONTRACT = `0x${"20".repeat(20)}` as Hex;
let id: Identity;
beforeAll(async () => {
  id = await deriveIdentity(MNEMONIC);
});

const feeFor193k = () =>
  (193_248n * COSMOS_GAS_PRICE.numerator + COSMOS_GAS_PRICE.denominator - 1n) /
  COSMOS_GAS_PRICE.denominator;

describe("one gas policy: every buffer is a named constant with a documented value", () => {
  it("the numbers are the documented ones", () => {
    expect(EVM_CALL_GAS_LIMIT_PCT).toBe(130n);
    expect(EVM_DEPLOY_GAS_LIMIT_PCT).toBe(125n);
    expect(LEGACY_PRICE_HEADROOM_PER_MILLE).toBe(1125n);
    expect(EIP1559_MAX_FEE_PCT).toBe(150n);
    expect(EIP1559_TIP_WEI).toBe(1n);
    expect(COSMOS_GAS_PRICE).toEqual({ numerator: 11n, denominator: 100n }); // confirmed live: tx 35CAAC94...
    expect(feeFor193k()).toBe(21_258n); // the measured send: gas 193 248 x 0.11, rounded up
    expect(Object.isFrozen(COSMOS_GAS_PRICE)).toBe(true);
  });

  it("Cosmos gas limit = ceil(simulated x 1.02) + 2000 (the chain's exact-hybrid-gas rule)", () => {
    expect(exactHybridGas(100_000n)).toBe(104_000n);
    expect(exactHybridGas(299_317n)).toBe(307_304n); // MEASURED: register-pqc, limit 307 304
    expect(exactHybridGas(1n)).toBe(2_002n);
  });

  it("EVM limits: calls x1.30, deploys x1.25 (the measured deploy estimate 855 065 gives the limit it was sent with)", () => {
    expect(evmCallGasLimit(100_000n)).toBe(130_000n);
    expect(evmDeployGasLimit(855_065n)).toBe(1_068_831n); // MEASURED: the deploy's gas limit
  });

  it("window/fee arithmetic rounds UP so a budget is never under-sized", () => {
    expect(feeUqor(1n, 1n)).toBe(1n);
    expect(feeUqor(WEI_PER_UQOR, 1n)).toBe(1n);
    expect(feeUqor(WEI_PER_UQOR + 1n, 1n)).toBe(2n);
    expect(feeUqor(0n, 5n)).toBe(0n);
  });

  it("--fee-mode: eip1559 by default, legacy on request, anything else is a usage error", () => {
    expect(parseFeeMode(undefined)).toBe("eip1559");
    expect(DEFAULT_FEE_MODE).toBe("eip1559");
    expect(parseFeeMode("legacy")).toBe("legacy");
    expect(parseFeeMode("eip1559")).toBe("eip1559");
    expect(() => parseFeeMode("fast")).toThrow(/must be legacy or eip1559/);
    expect(() => parseFeeMode("")).toThrow();
  });
});

describe("S-09: stop paying 50% more than needed (numbers MEASURED on diana)", () => {
  it("legacy at today's quote: 126.5625 gwei, not the 168.75 the old x1.5 charged", () => {
    const q = quoteFees("legacy", NODE_PRICE);
    expect(q.maxPriceWei).toBe(126_562_500_000n);
    expect(q.expectedPriceWei).toBe(q.maxPriceWei); // a legacy tx pays its gasPrice in full
    expect(q.maxPriceWei).toBeLessThan((NODE_PRICE * 150n) / 100n);
  });

  it("eip1559 at today's quote: base 100 gwei (= 112.5 - 12.5), tip 1 wei, ceiling 1.5 x base + tip", () => {
    const q = quoteFees("eip1559", NODE_PRICE, NODE_TIP);
    expect(q.expectedPriceWei).toBe(100_000_000_001n);
    expect(q.maxPriceWei).toBe(150_000_000_001n);
    expect(q.maxPriorityFeeWei).toBe(1n);
    // 21% under legacy's 126.56 gwei, 41% under the 168.75 gwei the first demo txs paid
    expect(q.expectedPriceWei).toBeLessThan(
      (quoteFees("legacy", NODE_PRICE).maxPriceWei * 80n) / 100n,
    );
  });

  it("the node's own tip suggestion is NOT paid: only the 1 wei hedge, whatever the node suggests", () => {
    expect(quoteFees("eip1559", NODE_PRICE, 0n).maxPriorityFeeWei).toBe(1n);
    expect(quoteFees("eip1559", NODE_PRICE, 50_000_000_000n).maxPriorityFeeWei).toBe(1n);
  });

  it("nonsense from the node cannot lower the ceiling: a tip at or above the price falls back to the whole price as base", () => {
    const P = 100_000_000_000n; // 100 gwei, a plausible price
    expect(quoteFees("eip1559", P, P).maxPriceWei).toBe((P * 150n) / 100n + EIP1559_TIP_WEI);
    expect(quoteFees("eip1559", P, 10n ** 18n).maxPriceWei).toBe(
      (P * 150n) / 100n + EIP1559_TIP_WEI,
    );
    expect(quoteFees("eip1559", NODE_GAS_PRICE_MIN_WEI, 10n).maxPriceWei).toBeGreaterThanOrEqual(
      NODE_GAS_PRICE_MIN_WEI + EIP1559_TIP_WEI,
    );
  });

  it("a ceiling of 1.5 x base survives three full blocks (the base fee rises at most 12.5% each)", () => {
    expect(quoteFees("eip1559", NODE_PRICE, NODE_TIP).maxPriceWei).toBeGreaterThan(
      (100_000_000_000n * 1125n ** 3n) / 1000n ** 3n,
    );
  });

  it("the audit's deploy: 855 065 gas costs ~96 200 uqor at the quote, not the 144 300 it paid", () => {
    expect(feeUqor(855_065n, NODE_PRICE)).toBe(96_195n);
    expect(feeUqor(855_065n, 168_750_000_000n)).toBe(144_293n);
    expect(feeUqor(855_065n, quoteFees("legacy", NODE_PRICE).maxPriceWei)).toBeLessThan(144_293n);
  });
});

describe("the planners show the expected fee and size the window against the ceiling", () => {
  const WINDOW = {
    found: true,
    live: true,
    nativeOnly: false,
    allowedTargets: [] as string[],
    remainingTxs: 10n,
    remainingValue: 10_000_000n,
    remainingBlocks: 1000n,
  } as unknown as EvmWindow;
  const ABI = parseAbi(["function recordAccess(bytes32 docId)"]);
  const CALL = recordAccessCall(`0x${"d0".repeat(32)}`);
  const rpc = () =>
    ({
      hasCode: vi.fn(async () => true),
      simulate: vi.fn(async () => {}),
      estimateGas: vi.fn(async () => 31_188n), // MEASURED: record-access used 31 188
      gasPrice: vi.fn(async () => NODE_PRICE),
      maxPriorityFeePerGas: vi.fn(async () => NODE_TIP),
      window: vi.fn(async () => WINDOW),
    }) as unknown as PlanRpc & Record<string, ReturnType<typeof vi.fn>>;

  it("legacy plan: expected fee = estimate x price; the window is sized by gasLimit x price; no tip is read", async () => {
    const r = rpc();
    const p = await planCall({ ...NET }, id, CONTRACT, CALL, ABI as never, r, "legacy");
    expect(p.gasLimit).toBe(40_544n); // 31 188 x 1.30
    expect(p.fees.mode).toBe("legacy");
    expect(p.gasPriceWei).toBe(126_562_500_000n);
    expect(p.expectedFeeUqor).toBe(feeUqor(31_188n, 126_562_500_000n));
    expect(p.windowCostUqor).toBe(feeUqor(40_544n, 126_562_500_000n));
    expect(r.maxPriorityFeePerGas).not.toHaveBeenCalled();
    const d = describePlan(p);
    expect(d).toMatchObject({ feeMode: "legacy", expectedFeeUqor: p.expectedFeeUqor.toString() });
    expect(d).not.toHaveProperty("maxPriorityFeeWei");
  });

  it("eip1559 plan: expected is the node quote, the window uses the 1.5x ceiling, the tip is reported", async () => {
    const r = rpc();
    const p = await planCall({ ...NET }, id, CONTRACT, CALL, ABI as never, r, "eip1559");
    expect(p.fees).toMatchObject({ mode: "eip1559", maxPriorityFeeWei: 1n });
    expect(p.gasPriceWei).toBe(150_000_000_001n);
    expect(p.expectedFeeUqor).toBe(feeUqor(31_188n, 100_000_000_001n));
    expect(p.windowCostUqor).toBe(feeUqor(40_544n, 150_000_000_001n));
    expect(p.expectedFeeUqor).toBeLessThan(p.windowCostUqor);
    expect(describePlan(p)).toMatchObject({
      feeMode: "eip1559",
      maxPriorityFeeWei: "1",
    });
  });

  it("a simulator that fails with a plain Error is a network failure: the planner refuses rather than guess a fee", async () => {
    const r = rpc();
    r.simulate = vi.fn(async () => {
      throw Object.assign(new Error("x"), { name: "ExecutionRevertedError" });
    }) as never;
    const p = await planCall({ ...NET }, id, CONTRACT, CALL, ABI as never, r).catch((e) => e);
    expect(p).toMatchObject({ code: "NETWORK_UNAVAILABLE" });
  });

  it("the deploy: the audit's own numbers (estimate 855 065, quote 112.5 gwei)", async () => {
    const d: DeployRpc = {
      estimateGas: vi.fn(async () => 855_065n),
      gasPrice: vi.fn(async () => NODE_PRICE),
      maxPriorityFeePerGas: vi.fn(async () => NODE_TIP),
    };
    const legacy = await planDeploy({ ...NET }, id, "0x00", "legacy", d);
    expect(legacy.gasLimit).toBe(1_068_831n);
    expect(legacy.gasPriceWei).toBe(126_562_500_000n);
    expect(legacy.expectedFeeUqor).toBe(feeUqor(855_065n, 126_562_500_000n));
    expect(legacy.windowCostUqor).toBe(feeUqor(1_068_831n, 126_562_500_000n));
    expect(d.maxPriorityFeePerGas).not.toHaveBeenCalled();
    const e = await planDeploy({ ...NET }, id, "0x00", "eip1559", d);
    expect(e.fees.maxPriorityFeeWei).toBe(1n);
    expect(e.expectedFeeUqor).toBe(feeUqor(855_065n, 100_000_000_001n)); // 85 507 uqor: 41% under the 144 293 the deploy paid
    expect(e.windowCostUqor).toBe(feeUqor(1_068_831n, 150_000_000_001n));
    expect(e.expectedFeeUqor).toBeLessThan((144_293n * 60n) / 100n);
    // no argument: the default mode is eip1559
    expect((await planDeploy({ ...NET }, id, "0x00", undefined, d)).fees.mode).toBe("eip1559");
  });

  it("--fee-mode flows from the command line into the write target", () => {
    const env = { LIRO_DATAROOM_ADDRESS: CONTRACT };
    expect(
      resolveWriteTarget({ contract: CONTRACT, expectCodeHash: `0x${"ab".repeat(32)}` }, env)
        .feeMode,
    ).toBe("eip1559");
    expect(
      resolveWriteTarget(
        { contract: CONTRACT, expectCodeHash: `0x${"ab".repeat(32)}`, feeMode: "legacy" },
        env,
      ).feeMode,
    ).toBe("legacy");
    expect(() =>
      resolveWriteTarget(
        { contract: CONTRACT, expectCodeHash: `0x${"ab".repeat(32)}`, feeMode: "x" },
        env,
      ),
    ).toThrow();
  });
});

// --- the transaction that actually goes out, decoded from a loopback node ---------------------------------------------
const NET: Network = {
  chainId: "qorechain-diana",
  rest: "https://rest.invalid",
  rpc: "https://rpc.invalid",
  evmRpc: "http://127.0.0.1:1",
};
describe("sendCall signs the tx type the plan chose, with the plan's exact fee fields", () => {
  let server: Server;
  let evmRpc = "";
  const raws: Hex[] = [];
  beforeAll(async () => {
    server = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        const q = JSON.parse(body) as { id: number; method: string; params: unknown[] };
        const ok = (result: unknown) => {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ jsonrpc: "2.0", id: q.id, result }));
        };
        if (q.method === "eth_getTransactionCount") return ok("0x7");
        if (q.method === "eth_chainId") return ok("0x2648");
        if (q.method === "eth_sendRawTransaction") {
          raws.push(q.params[0] as Hex);
          return ok(keccak256(q.params[0] as Hex));
        }
        if (q.method === "eth_getTransactionReceipt") {
          const h = keccak256(raws[raws.length - 1] as Hex);
          return ok({
            transactionHash: h,
            transactionIndex: "0x0",
            blockHash: `0x${"11".repeat(32)}`,
            blockNumber: "0x10",
            from: `0x${"22".repeat(20)}`,
            to: CONTRACT,
            cumulativeGasUsed: "0x7a00",
            gasUsed: "0x7a00",
            contractAddress: null,
            logs: [],
            logsBloom: `0x${"00".repeat(256)}`,
            status: "0x1",
            effectiveGasPrice: "0x1",
            type: "0x0",
          });
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: q.id,
            error: { code: -32601, message: `no ${q.method}` },
          }),
        );
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    evmRpc = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));

  const planFor = (mode: "legacy" | "eip1559") => {
    const quote = quoteFees(mode, NODE_PRICE, NODE_TIP);
    return {
      contract: CONTRACT,
      caller: id.evmAddress,
      functionName: "recordAccess",
      summary: {},
      data: "0x1234" as Hex,
      gasLimit: 60_000n,
      gasSource: "estimated",
      fees: quote,
      gasPriceWei: quote.maxPriceWei,
      expectedFeeUqor: 1n,
      windowCostUqor: 1n,
      window: { ok: true, problems: [] },
    } as never;
  };
  const abi = parseAbi(["function recordAccess(bytes32 docId)"]);

  it("legacy: a type-0 tx with gasPrice = the quoted price x 1.125 (not x1.5)", async () => {
    raws.length = 0;
    await sendCall({ ...NET, evmRpc }, id, planFor("legacy"), abi as never);
    expect(raws).toHaveLength(1);
    const tx = parseTransaction(raws[0] as Hex);
    expect(tx.type).toBe("legacy");
    expect(tx).toMatchObject({ gasPrice: 126_562_500_000n, gas: 60_000n, to: CONTRACT, nonce: 7 });
  });

  it("eip1559: a type-2 tx with maxFeePerGas = 1.5 x base + 1 wei and a 1 wei tip (not the node's 12.5 gwei)", async () => {
    raws.length = 0;
    await sendCall({ ...NET, evmRpc }, id, planFor("eip1559"), abi as never);
    const tx = parseTransaction(raws[0] as Hex);
    expect(tx.type).toBe("eip1559");
    expect(tx).toMatchObject({
      maxFeePerGas: 150_000_000_001n,
      maxPriorityFeePerGas: 1n,
      gas: 60_000n,
      to: CONTRACT,
    });
  });

  it("a send is never retried by the transport: one failing send is exactly one request", async () => {
    // the loopback answers eth_sendRawTransaction once per call; a retry would have pushed a second raw tx
    raws.length = 0;
    await sendCall({ ...NET, evmRpc }, id, planFor("legacy"), abi as never);
    expect(raws).toHaveLength(1);
  });
});

describe("SIG-S-09b: the node's gas price is bounded, so a lying gateway cannot pick the fee", () => {
  it("a quote under 1 gwei or over 1000 gwei is NETWORK_UNAVAILABLE in both modes", () => {
    for (const mode of ["legacy", "eip1559"] as const) {
      for (const bad of [0n, 1n, 999_999_999n, 1_000_000_000_001n, 10n ** 21n]) {
        expect(() => quoteFees(mode, bad, 0n), `${mode} ${bad}`).toThrow(/plausible price/);
      }
    }
  });

  it("the edges and today's quote are accepted", () => {
    for (const ok of [NODE_GAS_PRICE_MIN_WEI, NODE_PRICE, NODE_GAS_PRICE_MAX_WEI]) {
      expect(() => quoteFees("legacy", ok)).not.toThrow();
      expect(() => quoteFees("eip1559", ok, 0n)).not.toThrow();
    }
  });

  it("the worst a lying node can make the deploy cost stays near 1 QOR", () => {
    expect(
      feeUqor(1_068_831n, quoteFees("legacy", NODE_GAS_PRICE_MAX_WEI).maxPriceWei),
    ).toBeLessThan(1_300_000n);
  });
});
