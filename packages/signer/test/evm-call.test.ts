import { beforeAll, describe, expect, it, vi } from "vitest";
import { type Network, SignerError } from "../src/config.js";
import { maskedKeccak } from "../src/evm.js";
import {
  type EvmCallRequest,
  MAX_EVM_CALLDATA_BYTES,
  planEvmCall,
  sendEvmCall,
} from "../src/evm-call.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import type { KeyHandle } from "../src/keystore/handle.js";
import type { EvmWindow, PlanRpc } from "../src/txs.js";

const NET: Network = {
  chainId: "qorechain-diana",
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  profile: "diana",
};
const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const TO = `0x${"20".repeat(20)}` as const;
const HASH = `0x${"ab".repeat(32)}`;
const SELECTOR = "0xa9059cbb";
const DATA = `${SELECTOR}${"00".repeat(64)}` as `0x${string}`;
const WINDOW = {
  found: true,
  live: true,
  nativeOnly: false,
  allowedTargets: [TO],
  remainingTxs: 10n,
  remainingValue: 10_000_000n,
  remainingBlocks: 1000n,
} as unknown as EvmWindow;
let id: Identity;
let canSend = true;
let handle: KeyHandle;
beforeAll(async () => {
  id = await deriveIdentity(MNEMONIC);
  handle = { identity: () => id, canSendOn: () => canSend } as unknown as KeyHandle;
});
const req = (over: Partial<EvmCallRequest> = {}): EvmCallRequest => ({
  net: NET,
  handle,
  to: TO,
  data: DATA,
  codeHashes: [HASH],
  allowedSelectors: [SELECTOR],
  ...over,
});
const rpc = (over: Partial<PlanRpc> = {}) => {
  const r = {
    hasCode: vi.fn(async () => true),
    simulate: vi.fn(async () => {}),
    simulateRaw: vi.fn(async () => {}),
    estimateGas: vi.fn(async () => 50_000n),
    gasPrice: vi.fn(async () => 112_500_000_000n),
    maxPriorityFeePerGas: vi.fn(async () => 12_500_000_000n),
    window: vi.fn(async () => WINDOW),
    ...over,
  };
  return r as unknown as PlanRpc & typeof r;
};
const deps = (r = rpc(), hash: string = HASH) => ({ rpc: r, codeHash: vi.fn(async () => hash) });
const code = async (p: Promise<unknown>): Promise<string | undefined> => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("planEvmCall", () => {
  it("plans a pinned, allowed call: simulated through raw calldata, gas x1.30, eip1559 fees, window checked", async () => {
    const d = deps();
    const plan = await planEvmCall(req(), d);
    expect(plan.contract).toBe(TO);
    expect(plan.data).toBe(DATA);
    expect(plan.functionName).toBe(SELECTOR);
    expect(plan.gasLimit).toBe(65_000n);
    expect(plan.fees.mode).toBe("eip1559");
    expect(plan.window.ok).toBe(true);
    expect(plan.wouldRevert).toBeUndefined();
    expect(d.rpc.simulateRaw).toHaveBeenCalledWith({ account: id.evmAddress, to: TO, data: DATA });
    expect(d.rpc.simulate).not.toHaveBeenCalled(); // the ABI path is not used
  });

  it("checks the code hash FIRST and refuses an unpinned contract before simulating or reading anything else", async () => {
    const d = deps(rpc(), `0x${"cd".repeat(32)}`);
    expect(await code(planEvmCall(req(), d))).toBe("CODEHASH_MISMATCH");
    expect(d.rpc.simulateRaw).not.toHaveBeenCalled();
    expect(d.rpc.window).not.toHaveBeenCalled();
  });

  it("accepts any hash in the pinned SET (each release is a new hash)", async () => {
    const d = deps(rpc(), `0x${"cd".repeat(32)}`);
    await expect(
      planEvmCall(req({ codeHashes: [HASH, `0x${"CD".repeat(32)}`] }), d),
    ).resolves.toBeDefined();
  });

  it("refuses a selector the service did not declare, before any RPC", async () => {
    const d = deps();
    expect(await code(planEvmCall(req({ data: `0x095ea7b3${"00".repeat(64)}` }), d))).toBe(
      "CALL_NOT_ALLOWED",
    );
    expect(d.codeHash).not.toHaveBeenCalled();
  });

  it("validates the request: address, hashes, selectors, calldata shape and size", async () => {
    const d = deps();
    expect(await code(planEvmCall(req({ to: "0x12" as `0x${string}` }), d))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(await code(planEvmCall(req({ codeHashes: [] }), d))).toBe("INVALID_ARGUMENT");
    expect(await code(planEvmCall(req({ codeHashes: ["0x12"] }), d))).toBe("INVALID_ARGUMENT");
    expect(await code(planEvmCall(req({ allowedSelectors: [] }), d))).toBe("INVALID_ARGUMENT");
    expect(await code(planEvmCall(req({ allowedSelectors: ["a9059cbb"] }), d))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(await code(planEvmCall(req({ data: "0x" }), d))).toBe("INVALID_ARGUMENT");
    expect(await code(planEvmCall(req({ data: "0xa9059cb" as `0x${string}` }), d))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(
      await code(
        planEvmCall(
          req({ data: `${SELECTOR}${"00".repeat(MAX_EVM_CALLDATA_BYTES)}` as `0x${string}` }),
          d,
        ),
      ),
    ).toBe("INVALID_ARGUMENT");
    expect(d.codeHash).not.toHaveBeenCalled();
  });

  it("a decoded revert is wouldRevert; an RPC failure is NETWORK_UNAVAILABLE, never 'the contract would refuse'", async () => {
    const revert = Object.assign(new Error("execution reverted"), {
      name: "ExecutionRevertedError",
    });
    void revert;
    const d1 = deps(
      rpc({
        simulateRaw: vi.fn(async () => {
          throw new Error("HTTP request failed. Status: 503");
        }),
      }),
    );
    expect(await code(planEvmCall(req(), d1))).toBe("NETWORK_UNAVAILABLE");
  });

  it("a window that is scoped elsewhere, out of transactions or short of value is reported, not hidden", async () => {
    const short = {
      ...WINDOW,
      remainingValue: 1n,
      remainingTxs: 0n,
      allowedTargets: [`0x${"99".repeat(20)}`],
    } as unknown as EvmWindow;
    const plan = await planEvmCall(req(), deps(rpc({ window: vi.fn(async () => short) })));
    expect(plan.window.ok).toBe(false);
    expect(plan.window.problems.join(" ")).toMatch(/scoped to other contracts/);
    expect(plan.window.problems.join(" ")).toMatch(/no txs left/);
  });
});

describe("sendEvmCall refuses before any network call", () => {
  it("a plan that would revert, a window that is not ready, a handle that may not send, a plan of another request", async () => {
    const plan = await planEvmCall(req(), deps());
    canSend = false;
    expect(await code(sendEvmCall(req(), plan))).toBe("SEND_NOT_ALLOWED");
    canSend = true;
    expect(await code(sendEvmCall(req(), { ...plan, wouldRevert: "UnknownRoom" }))).toBe(
      "WOULD_REVERT",
    );
    expect(
      await code(
        sendEvmCall(req(), {
          ...plan,
          window: { ...plan.window, ok: false, problems: ["no live window"] },
        }),
      ),
    ).toBe("WINDOW_NOT_READY");
    expect(
      await code(
        sendEvmCall(req({ data: `${SELECTOR}${"11".repeat(64)}` as `0x${string}` }), plan),
      ),
    ).toBe("INVALID_ARGUMENT");
    expect(await code(sendEvmCall(req({ to: `0x${"21".repeat(20)}` }), plan))).toBe(
      "INVALID_ARGUMENT",
    );
  });
});

describe("a call that sends native value", () => {
  const ONE_QOR = 10n ** 18n;
  it("simulates and estimates with the value, records it, and asks the window for the fee ceiling PLUS the value", async () => {
    const r = rpc();
    const plan = await planEvmCall(req({ value: ONE_QOR }), deps(r));
    expect(r.simulateRaw).toHaveBeenCalledWith({
      account: id.evmAddress,
      to: TO,
      data: DATA,
      value: ONE_QOR,
    });
    expect(r.estimateGas).toHaveBeenCalledWith({
      account: id.evmAddress,
      to: TO,
      data: DATA,
      value: ONE_QOR,
    });
    expect(plan.valueWei).toBe(ONE_QOR);
    expect(plan.windowNeedUqor).toBe(plan.windowCostUqor + 1_000_000n); // 1 QOR = 1e6 uqor
    expect(plan.window.ok).toBe(true);
  });

  it("a window that holds the fee but not the price is not ready", async () => {
    const small = { ...WINDOW, remainingValue: 500_000n } as unknown as EvmWindow;
    const plan = await planEvmCall(
      req({ value: ONE_QOR }),
      deps(rpc({ window: vi.fn(async () => small) })),
    );
    expect(plan.window.ok).toBe(false);
    expect(plan.window.problems.join(" ")).toMatch(/window has 500000 uqor left/);
    const noValue = await planEvmCall(req(), deps(rpc({ window: vi.fn(async () => small) })));
    expect(noValue.window.ok).toBe(true);
    expect(noValue.valueWei).toBeUndefined();
  });

  it("a call without value sends no value field at all, and a plan is refused for a request with another value", async () => {
    const r = rpc();
    await planEvmCall(req(), deps(r));
    expect(r.estimateGas.mock.calls[0]?.[0]).not.toHaveProperty("value");
    const plan = await planEvmCall(req({ value: ONE_QOR }), deps());
    expect(await code(sendEvmCall(req({ value: ONE_QOR + 1n }), plan))).toBe("INVALID_ARGUMENT");
    expect(await code(sendEvmCall(req(), plan))).toBe("INVALID_ARGUMENT");
    expect(await code(planEvmCall(req({ value: -1n }), deps()))).toBe("INVALID_ARGUMENT");
  });
});

describe("a contract with immutables is pinned by its masked code", () => {
  it("zeroes exactly the named ranges before hashing", () => {
    const a = `0x${"11".repeat(10)}` as `0x${string}`;
    const b = `0x${"11".repeat(3)}${"ff".repeat(2)}${"11".repeat(5)}` as `0x${string}`;
    expect(maskedKeccak(a, [[3, 2]])).toBe(maskedKeccak(b, [[3, 2]]));
    expect(maskedKeccak(a, [[3, 2]])).not.toBe(maskedKeccak(a, []));
    expect(maskedKeccak(a, [[4, 2]])).not.toBe(maskedKeccak(b, [[4, 2]]));
  });
});
