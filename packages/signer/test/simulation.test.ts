import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import {
  createPublicClient,
  encodeErrorResult,
  type Hex,
  http,
  parseAbi,
  toFunctionSelector,
} from "viem";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { type ChainState } from "../src/chain.js";
import { type Network, SignerError } from "../src/config.js";
import { broadcast, buildPlan, classifySimulation, dryRun, type TxPlan } from "../src/flow.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import { retryAsync } from "../src/retry.js";
import {
  classifyEvmError,
  type EvmWindow,
  type PlanRpc,
  planCall,
  recordAccessCall,
} from "../src/txs.js";

// Public BIP-39 test vector, never funded.
const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NET: Network = {
  chainId: "qorechain-diana",
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  signBytesVersion: "v2",
};
const ON_CHAIN: ChainState = {
  pqc: { registered: false },
  kem: { registered: false },
  account: { accountNumber: 7n, sequence: 3n },
  balanceUqor: 5_000_000n,
};
const SEND = { to: "qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94", amountUqor: 1n, persona: "alice" };
const WINDOW = {
  blocks: 100,
  maxTxs: 1,
  maxValueUqor: 1000n,
  allowedTargets: ["0x201182cf11d32f379ad340202b4130b1cd12dea0"],
};
let id: Identity;
beforeAll(async () => {
  id = await deriveIdentity(MNEMONIC);
});

// The bodies below are what diana actually answered when probed read-only (see the audit notes).
const REFUSED_BODY = JSON.stringify({
  code: 2,
  message:
    "qor1abc already has this exact public key registered; the registration is already done and sending it again can only fail, so it was not admitted (no fee charged): PQC account already registered",
  details: [],
});

describe("classifySimulation: the node's answer, read by its gRPC status and not by the HTTP status", () => {
  it("200 with gas_used is a success", () => {
    expect(classifySimulation(200, JSON.stringify({ gas_info: { gas_used: "299317" } }))).toEqual({
      status: "ok",
      gasUsed: 299317n,
    });
  });

  it("MEASURED: a real refusal (HTTP 500, gRPC code 2) is `refused`, with the node's own words", () => {
    const o = classifySimulation(500, REFUSED_BODY);
    expect(o.status).toBe("refused");
    if (o.status === "refused") {
      expect(o.code).toBe(2);
      expect(o.message).toMatch(/already registered/);
    }
  });

  it("a malformed tx (500 / code 2) and an invalid argument (400 / code 3) are refusals too", () => {
    expect(
      classifySimulation(500, '{"code":2,"message":"tx parse error","details":[]}').status,
    ).toBe("refused");
    expect(classifySimulation(400, '{"code":3,"message":"bad request","details":[]}').status).toBe(
      "refused",
    );
  });

  it("MEASURED: an unimplemented route (501 / code 12) cannot judge the tx, so it is `unavailable`", () => {
    expect(
      classifySimulation(501, '{"code":12,"message":"Not Implemented","details":[]}').status,
    ).toBe("unavailable");
  });

  it("MEASURED: the gateway's own overload text, HTML error pages and empty bodies are `unavailable`", () => {
    for (const [status, body] of [
      [503, "too many concurrent requests\n"],
      [502, "<html>Bad Gateway</html>"],
      [504, ""],
      [500, "not json"],
    ] as const) {
      expect(classifySimulation(status, body).status, `${status} ${body}`).toBe("unavailable");
    }
  });

  it("gRPC statuses that say nothing about the tx (exhausted, unavailable, deadline, internal) are `unavailable`", () => {
    for (const code of [1, 4, 8, 13, 14, 15]) {
      const o = classifySimulation(500, JSON.stringify({ code, message: "x", details: [] }));
      expect(o.status, `code ${code}`).toBe("unavailable");
    }
    expect(classifySimulation(429, '{"code":2,"message":"slow down"}').status).toBe("unavailable");
  });

  it("SIG-S-03c: a 21 000 stub (the EVM intrinsic cost) is not a believable Cosmos simulation: the floor is 100 000", async () => {
    for (const used of ["21000", "99999"]) {
      const f = vi.fn(
        async () => new Response(JSON.stringify({ gas_info: { gas_used: used } }), { status: 200 }),
      );
      await expect(
        buildPlan("register-pqc", id, NET, ON_CHAIN, f as never, {}, async () => {}),
      ).rejects.toMatchObject({ code: "SIMULATION_IMPLAUSIBLE" });
    }
    const f = vi.fn(
      async () =>
        new Response(JSON.stringify({ gas_info: { gas_used: "100000" } }), { status: 200 }),
    );
    const plan = await buildPlan("register-pqc", id, NET, ON_CHAIN, f as never, {}, async () => {});
    expect(plan.gasSource).toBe("simulated");
  });

  it("a zero or absurd gas_used is no estimate: unavailable, never ok (it would size a doomed gas limit)", () => {
    for (const used of ["0", "99999999999", "49100000"]) {
      expect(
        classifySimulation(200, JSON.stringify({ gas_info: { gas_used: used } })).status,
        used,
      ).toBe("unavailable");
    }
    // a usage whose limit (x1.02 + 2000) still fits under the 50,000,000 cap is accepted
    expect(
      classifySimulation(200, JSON.stringify({ gas_info: { gas_used: "49000000" } })).status,
    ).toBe("ok");
  });

  it("auth, proxy and timeout statuses are about the connection, not the tx: unavailable even with a refusal-shaped body", () => {
    for (const status of [401, 403, 407, 408, 425]) {
      expect(
        classifySimulation(status, '{"code":7,"message":"forbidden"}').status,
        `${status}`,
      ).toBe("unavailable");
    }
  });

  it("transient node errors that arrive as gRPC code 2 are unavailable, a real refusal with code 2 is not", () => {
    for (const message of [
      "context deadline exceeded",
      "mempool is full: number of txs 5000 (max: 5000)",
      "read tcp 10.0.0.1:26657: connection reset by peer",
      "post failed: EOF",
      "service temporarily unavailable, please try again",
    ]) {
      expect(classifySimulation(500, JSON.stringify({ code: 2, message })).status, message).toBe(
        "unavailable",
      );
    }
    expect(classifySimulation(500, REFUSED_BODY).status).toBe("refused");
  });

  it("a 200 without gas_used and a JSON error without code/message are `unavailable`, never `ok`", () => {
    expect(classifySimulation(200, "{}").status).toBe("unavailable");
    expect(classifySimulation(500, '{"error":"x"}').status).toBe("unavailable");
    expect(classifySimulation(500, "null").status).toBe("unavailable");
  });
});

describe("retryAsync", () => {
  it("retries only what the predicate calls retryable, with doubling delays", async () => {
    const sleep = vi.fn(async () => {});
    let n = 0;
    const out = await retryAsync(
      async () => ++n,
      (v) => v < 3,
      { attempts: 5, baseDelayMs: 100, sleep },
    );
    expect(out).toBe(3);
    expect(sleep.mock.calls.map((c) => c[0])).toEqual([100, 200]);
  });

  it("gives back the last outcome once the attempts are used up", async () => {
    const sleep = vi.fn(async () => {});
    const out = await retryAsync(
      async (a) => a,
      () => true,
      { attempts: 3, baseDelayMs: 1, sleep },
    );
    expect(out).toBe(3);
    expect(sleep).toHaveBeenCalledTimes(2);
  });
});

describe("buildPlan: a simulation that failed is never silently replaced by a fixed gas cap", () => {
  const response = (status: number, body: string) => ({ status, text: async () => body });
  const fakeFetch = (answers: Array<[number, string] | Error>) => {
    const f = vi.fn(async () => {
      const a = answers.shift();
      if (!a) throw new Error("unexpected extra request");
      if (a instanceof Error) throw a;
      return response(a[0], a[1]) as unknown as Response;
    });
    return f;
  };
  const OK: [number, string] = [200, JSON.stringify({ gas_info: { gas_used: "300000" } })];
  const sleep = vi.fn(async () => {});

  it("a successful simulation sets the gas from the node (x1.02 + 2000) and says so", async () => {
    const f = fakeFetch([OK]);
    const plan = await buildPlan("register-pqc", id, NET, ON_CHAIN, f as never, {}, sleep);
    expect(plan.gasSource).toBe("simulated");
    expect(plan.gas).toBe(306_000n + 2000n);
    expect(plan.simulation).toEqual({ status: "ok" });
  });

  it("MEASURED shape: a refusal is kept on the plan, NOT retried, and NOT turned into a cap-sized fee to send", async () => {
    const f = fakeFetch([[500, REFUSED_BODY]]);
    const plan = await buildPlan("register-pqc", id, NET, ON_CHAIN, f as never, {}, sleep);
    expect(f).toHaveBeenCalledTimes(1);
    expect(plan.simulation.status).toBe("refused");
    expect(plan.simulation).toMatchObject({ code: 2 });
    const report = await dryRun(plan, id, NET);
    expect(report.simulation.status).toBe("refused");
  });

  it("an unreachable or overloaded node is retried 3 times (400 ms, then 800 ms) and then fails: nothing to send", async () => {
    const delays = vi.fn(async () => {});
    const f = fakeFetch([
      [503, "too many concurrent requests\n"],
      new Error("socket hang up"),
      [504, ""],
    ]);
    await expect(
      buildPlan("register-pqc", id, NET, ON_CHAIN, f as never, {}, delays),
    ).rejects.toMatchObject({ code: "NETWORK_UNAVAILABLE" });
    expect(f).toHaveBeenCalledTimes(3);
    expect(delays.mock.calls.map((c) => c[0])).toEqual([400, 800]);
  });

  it("a transient failure followed by a success is a success", async () => {
    const f = fakeFetch([[503, "too many concurrent requests\n"], OK]);
    const plan = await buildPlan("register-kem", id, NET, ON_CHAIN, f as never, {}, sleep);
    expect(f).toHaveBeenCalledTimes(2);
    expect(plan.simulation.status).toBe("ok");
  });

  it("a simulated figure outside the plausible range for the step is refused, so a hostile gateway cannot pick the fee", async () => {
    const used = (n: bigint): [number, string] => [
      200,
      JSON.stringify({ gas_info: { gas_used: n.toString() } }),
    ];
    // 49,000,000 passes the chain cap but would mean a ~7.5 QOR fee for a send
    for (const n of [1n, 20_999n, 500_001n, 49_000_000n]) {
      await expect(
        buildPlan("send", id, NET, ON_CHAIN, fakeFetch([used(n)]) as never, { send: SEND }, sleep),
        `${n}`,
      ).rejects.toMatchObject({ code: "SIMULATION_IMPLAUSIBLE" });
    }
    // the measured usage of each step is accepted
    const measured: Array<["register-pqc" | "register-kem" | "open-window" | "send", bigint]> = [
      ["register-pqc", 299_317n],
      ["register-kem", 268_226n],
      ["open-window", 189_740n],
      ["send", 201_211n],
    ];
    for (const [step, n] of measured) {
      const plan = await buildPlan(
        step,
        id,
        NET,
        ON_CHAIN,
        fakeFetch([used(n)]) as never,
        step === "send" ? { send: SEND } : step === "open-window" ? { window: WINDOW } : {},
        sleep,
      );
      expect(plan.gasSource, step).toBe("simulated");
    }
  });

  it("an account that does not exist yet is not simulated at all; the plan says why", async () => {
    const f = fakeFetch([]);
    const plan = await buildPlan(
      "register-pqc",
      id,
      NET,
      { ...ON_CHAIN, account: null },
      f as never,
      {},
      sleep,
    );
    expect(f).not.toHaveBeenCalled();
    expect(plan.simulation.status).toBe("skipped");
    expect(plan.gasSource).toBe("fixed-cap");
  });
});

describe("broadcast: the last line of defence refuses a tx the node already refused", () => {
  it("throws TX_WOULD_FAIL before touching the network (the RPC here is unreachable)", async () => {
    const plan = {
      simulation: { status: "refused", code: 2, message: "already registered" },
      fee: { amount: [{ denom: "uqor", amount: "1" }], gas: "1" },
    } as unknown as TxPlan;
    await expect(broadcast(plan, id, NET)).rejects.toMatchObject({
      code: "TX_WOULD_FAIL",
      message: expect.stringContaining("already registered"),
    });
  });
});

// --- the EVM side: real viem errors from a loopback JSON-RPC server ---------------------------------------------
const ABI = parseAbi([
  "error UnknownDocument()",
  "function getDocument(bytes32 docId) view returns (uint256)",
]);
const SELECTOR = toFunctionSelector("UnknownDocument()");
type Mode = "revert-with-data" | "revert-bare" | "http503" | "garbage";
let mode: Mode = "http503";
let server: Server;
let url = "";
let errors: Record<Mode, unknown> = {} as never;

async function callWith(m: Mode): Promise<unknown> {
  mode = m;
  const pub = createPublicClient({ transport: http(url, { retryCount: 0 }) });
  try {
    await pub.simulateContract({
      address: `0x${"20".repeat(20)}`,
      abi: ABI,
      functionName: "getDocument",
      args: [`0x${"d0".repeat(32)}`],
      account: `0x${"11".repeat(20)}`,
    });
  } catch (e) {
    return e;
  }
  throw new Error(`no error for ${m}`);
}

beforeAll(async () => {
  server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => {
      body += c;
    });
    req.on("end", () => {
      const rpcId = (JSON.parse(body || "{}") as { id?: number }).id ?? 1;
      if (mode === "http503") {
        res.writeHead(503, { "content-type": "text/plain" });
        res.end("too many concurrent requests\n");
      } else if (mode === "garbage") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end("<<not json>>");
      } else {
        const data =
          mode === "revert-with-data"
            ? encodeErrorResult({ abi: ABI, errorName: "UnknownDocument" })
            : undefined;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpcId,
            error: { code: 3, message: "execution reverted", ...(data ? { data } : {}) },
          }),
        );
      }
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  errors = {
    "revert-with-data": await callWith("revert-with-data"),
    "revert-bare": await callWith("revert-bare"),
    http503: await callWith("http503"),
    garbage: await callWith("garbage"),
  };
});
afterAll(() => new Promise<void>((r) => server.close(() => r())));

describe("classifyEvmError: only a revert is a revert", () => {
  it("a decoded custom error is a revert and carries its name", () => {
    expect(SELECTOR).toMatch(/^0x[0-9a-f]{8}$/);
    expect(classifyEvmError(errors["revert-with-data"])).toEqual({
      kind: "revert",
      reason: "UnknownDocument",
    });
  });

  it("a bare 'execution reverted' (no data) is a revert", () => {
    expect(classifyEvmError(errors["revert-bare"]).kind).toBe("revert");
  });

  it("HTTP 503 and a garbage body are network failures, NOT reverts", () => {
    expect(classifyEvmError(errors.http503).kind).toBe("network");
    expect(classifyEvmError(errors.garbage).kind).toBe("network");
  });

  it("non-viem errors are network failures", () => {
    expect(classifyEvmError(new TypeError("fetch failed")).kind).toBe("network");
  });
});

describe("planCall: a failed RPC is NETWORK_UNAVAILABLE, a decoded revert is `wouldRevert`", () => {
  const WINDOW = {
    found: true,
    live: true,
    nativeOnly: false,
    allowedTargets: [] as string[],
    remainingTxs: 10n,
    remainingValue: 10_000_000n,
    remainingBlocks: 1000n,
  } as unknown as EvmWindow;
  const CONTRACT = `0x${"20".repeat(20)}` as Hex;
  const ABI_FULL = parseAbi(["function recordAccess(bytes32 docId)"]);
  const CALL = recordAccessCall(`0x${"d0".repeat(32)}`);
  const rpc = (over: Partial<PlanRpc> = {}) => {
    const r = {
      hasCode: vi.fn(async () => true),
      simulate: vi.fn(async () => {}),
      estimateGas: vi.fn(async () => 50_000n),
      gasPrice: vi.fn(async () => 100_000_000_000n),
      maxPriorityFeePerGas: vi.fn(async () => 12_500_000_000n),
      window: vi.fn(async () => WINDOW),
      ...over,
    };
    return r as unknown as PlanRpc & typeof r;
  };
  const plan = (r: PlanRpc) => planCall(NET, id, CONTRACT, CALL, ABI_FULL as never, r);

  it("success: gas = estimate x 1.30, price = node x 1.125 (legacy), window fits", async () => {
    const p = await planCall(NET, id, CONTRACT, CALL, ABI_FULL as never, rpc(), "legacy");
    expect(p.gasLimit).toBe(65_000n);
    expect(p.gasPriceWei).toBe(112_500_000_000n);
    expect(p.gasSource).toBe("estimated");
    expect(p.wouldRevert).toBeUndefined();
    expect(p.window.ok).toBe(true);
  });

  it("MEASURED failure: an overloaded gateway (503) while simulating is NETWORK_UNAVAILABLE, never 'would revert'", async () => {
    const r = rpc({ simulate: vi.fn(async () => Promise.reject(errors.http503)) });
    await expect(plan(r)).rejects.toMatchObject({ code: "NETWORK_UNAVAILABLE" });
    expect(r.estimateGas).not.toHaveBeenCalled();
  });

  it("a decoded revert is reported as wouldRevert with its name, and no gas is estimated", async () => {
    const r = rpc({ simulate: vi.fn(async () => Promise.reject(errors["revert-with-data"])) });
    const p = await plan(r);
    expect(p.wouldRevert).toBe("UnknownDocument");
    expect(p.gasSource).toBe("fallback");
    expect(r.estimateGas).not.toHaveBeenCalled();
  });

  it("a network failure while estimating gas is NETWORK_UNAVAILABLE; a revert there is wouldRevert", async () => {
    await expect(
      plan(rpc({ estimateGas: vi.fn(async () => Promise.reject(errors.garbage)) })),
    ).rejects.toMatchObject({ code: "NETWORK_UNAVAILABLE" });
    const p = await plan(
      rpc({ estimateGas: vi.fn(async () => Promise.reject(errors["revert-bare"])) }),
    );
    expect(p.wouldRevert).toBe("execution reverted");
  });

  it("a failure reading the code, the price or the window is NETWORK_UNAVAILABLE", async () => {
    for (const over of [
      { hasCode: vi.fn(async () => Promise.reject(errors.http503)) },
      { gasPrice: vi.fn(async () => Promise.reject(errors.http503)) },
      { window: vi.fn(async () => Promise.reject(new TypeError("fetch failed"))) },
    ]) {
      await expect(plan(rpc(over))).rejects.toBeInstanceOf(SignerError);
      await expect(plan(rpc(over))).rejects.toMatchObject({ code: "NETWORK_UNAVAILABLE" });
    }
  });

  it("no code at the address is NO_CONTRACT", async () => {
    await expect(plan(rpc({ hasCode: vi.fn(async () => false) }))).rejects.toMatchObject({
      code: "NO_CONTRACT",
    });
  });
});
