import { beforeAll, describe, expect, it, vi } from "vitest";
import type { ChainState } from "../src/chain.js";
import { type Network, SignerError } from "../src/config.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import type { KeyHandle } from "../src/keystore/handle.js";
import type { EvmWindow } from "../src/txs.js";
import {
  broadcastWindow,
  MAX_WINDOW_BLOCKS,
  MAX_WINDOW_TXS,
  planWindowFor,
  windowNeed,
  windowNeedsRotation,
} from "../src/window-plan.js";

const NET: Network = {
  chainId: "qorechain-diana",
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  signBytesVersion: "v2",
  profile: "diana",
};
const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const A = `0x${"AA".repeat(20)}`;
const B = `0x${"bb".repeat(20)}`;
const plan = (contract: string, windowCostUqor: bigint) => ({
  contract: contract as `0x${string}`,
  windowCostUqor,
});
const win = (over: Record<string, unknown> = {}) =>
  ({
    found: true,
    live: true,
    nativeOnly: false,
    allowedTargets: [A.toLowerCase()],
    remainingTxs: 100n,
    remainingValue: 1_000_000n,
    remainingBlocks: 10_000n,
    ...over,
  }) as unknown as EvmWindow;
const code = async (p: Promise<unknown> | (() => unknown)): Promise<string | undefined> => {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("windowNeed (pure)", () => {
  it("transactions = number of plans, value = the SUM of the ceilings + 10% (rounded up), targets unique", () => {
    const n = windowNeed([plan(A, 6_000n), plan(A, 6_001n), plan(B, 100n)]);
    expect(n.maxTxs).toBe(3);
    expect(n.maxValueUqor).toBe((12_101n * 110n + 99n) / 100n);
    expect(n.allowedTargets).toHaveLength(2);
    expect(n.allowedTargets.every((t) => t === t.toLowerCase())).toBe(true);
  });
  it("margin 0 is exact; bad input is refused", () => {
    expect(windowNeed([plan(A, 10n)], 0n).maxValueUqor).toBe(10n);
    expect(() => windowNeed([])).toThrow(/no calls/);
    expect(() => windowNeed(Array.from({ length: MAX_WINDOW_TXS + 1 }, () => plan(A, 1n)))).toThrow(
      /at most/,
    );
    expect(() => windowNeed([plan(A, 1n)], -1n)).toThrow();
    expect(() => windowNeed([plan(A, 1n)], 101n)).toThrow();
  });
});

describe("windowNeedsRotation (pure): reopen only when what is left cannot cover what comes next", () => {
  const next = [plan(A, 6_000n), plan(A, 6_000n)];
  it("found:false (never opened, or deleted by an ML-DSA key rotation) and not live mean open", () => {
    expect(windowNeedsRotation(win({ found: false }), next).open).toBe(true);
    expect(windowNeedsRotation(win({ found: false }), next).reason).toMatch(/key rotation/);
    expect(windowNeedsRotation(win({ live: false }), next).open).toBe(true);
  });
  it("a live window with enough of everything is LEFT ALONE (reopening would discard its remainder)", () => {
    expect(windowNeedsRotation(win(), next)).toEqual({
      open: false,
      reason: "the window covers the next calls",
    });
  });
  it("short on transactions, value or blocks, or not scoped to a target: open, and say what would be lost", () => {
    const t = windowNeedsRotation(win({ remainingTxs: 1n }), next);
    expect(t.open).toBe(true);
    expect(t.lost).toEqual({ txs: "1", valueUqor: "1000000" });
    expect(windowNeedsRotation(win({ remainingValue: 13_000n }), next).open).toBe(true); // 12,000 + 10% = 13,200
    expect(windowNeedsRotation(win({ remainingBlocks: 599n }), next).reason).toMatch(/blocks left/);
    expect(windowNeedsRotation(win({ allowedTargets: [B] }), next).reason).toMatch(/not scoped/);
    expect(windowNeedsRotation(win({ nativeOnly: true }), next).open).toBe(true);
  });
  it("exact boundaries do not trigger a reopen; one unit short does", () => {
    const need = windowNeed(next);
    expect(
      windowNeedsRotation(
        win({ remainingTxs: 2n, remainingValue: need.maxValueUqor, remainingBlocks: 600n }),
        next,
      ).open,
    ).toBe(false);
    expect(windowNeedsRotation(win({ remainingValue: need.maxValueUqor - 1n }), next).open).toBe(
      true,
    );
    expect(windowNeedsRotation(win({ remainingTxs: 1n }), next).open).toBe(true);
  });
  it("an unscoped window (empty target list) covers any target", () => {
    expect(windowNeedsRotation(win({ allowedTargets: [] }), [plan(B, 1n)]).open).toBe(false);
  });
});

describe("planWindowFor and broadcastWindow", () => {
  let id: Identity;
  let canSend = true;
  let handle: KeyHandle;
  beforeAll(async () => {
    id = await deriveIdentity(MNEMONIC);
    handle = { identity: () => id, canSendOn: () => canSend } as unknown as KeyHandle;
  });
  const state = (over: Partial<ChainState> = {}): ChainState => ({
    pqc: { registered: true, publicKey: id.pqc.publicKey },
    kem: { registered: false },
    account: { accountNumber: 7n, sequence: 3n },
    balanceUqor: 5_000_000n,
    ...over,
  });
  const deps = (st?: ChainState) => ({
    readChainState: async () => st ?? state(),
    fetch: vi.fn(
      async () =>
        new Response(JSON.stringify({ gas_info: { gas_used: "190000" } }), { status: 200 }),
    ) as unknown as typeof fetch,
    sleep: async () => {},
  });
  const plans = [plan(A, 6_000n), plan(A, 6_000n)];

  it("plans an open sized for the calls: scoped to their targets, maxTxs and summed value, a full 7-hour window", async () => {
    const w = await planWindowFor({ net: NET, handle, plans }, deps());
    expect(w.plan.step).toBe("open-window");
    expect(w.blocks).toBe(MAX_WINDOW_BLOCKS);
    expect(w.need.maxTxs).toBe(2);
    const v = w.plan.messages[0]?.value as {
      maxTxs: number;
      maxValue: string;
      allowedTargets: string[];
      blocks: number;
    };
    expect(String(v.maxTxs)).toBe("2"); // the SDK encodes it as a string
    expect(v.maxValue).toBe(w.need.maxValueUqor.toString());
    expect(v.allowedTargets).toHaveLength(1);
    expect(w.openFeeUqor).toBeGreaterThan(0n);
    expect(w.plan.simulation.status).toBe("ok");
  });
  it("refuses bad block counts and an account without its own ML-DSA key", async () => {
    expect(
      await code(planWindowFor({ net: NET, handle, plans, blocks: MAX_WINDOW_BLOCKS + 1 }, deps())),
    ).toBe("INVALID_ARGUMENT");
    expect(await code(planWindowFor({ net: NET, handle, plans, blocks: 0 }, deps()))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(
      await code(
        planWindowFor({ net: NET, handle, plans }, deps(state({ pqc: { registered: false } }))),
      ),
    ).toBe("ORDER_NEEDS_PQC_KEY");
  });
  it("broadcastWindow refuses another kind of plan, and a handle that may not send", async () => {
    const w = await planWindowFor({ net: NET, handle, plans }, deps());
    expect(await code(broadcastWindow({ net: NET, handle }, { ...w.plan, step: "native" }))).toBe(
      "INVALID_ARGUMENT",
    );
    canSend = false;
    expect(await code(broadcastWindow({ net: NET, handle }, w.plan))).toBe("SEND_NOT_ALLOWED");
    canSend = true;
  });
});
