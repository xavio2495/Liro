import { liroRoomsAbi } from "@liro/abi";
import { decodeFunctionData, type Hex } from "viem";
import { describe, expect, it } from "vitest";
import type { AnchorOp } from "../src/anchor.js";
import { AnchorSubmitError } from "../src/anchor.js";
import {
  ANCHOR_BATCH_SELECTOR,
  ANCHOR_SELECTOR,
  type AnchorSignerLib,
  encodeAnchor,
  SignerAnchorTx,
} from "../src/anchor-tx.js";

const CONTRACT = "0x1111111111111111111111111111111111111111" as Hex;
const key = { address: "qor1sponsor", evmAddress: "0x2222222222222222222222222222222222222222" };
const op = (n: number): AnchorOp => ({
  roomId: "a".repeat(64),
  docId: n.toString(16).padStart(64, "0"),
  epoch: "3",
  manifestHash: "b".repeat(64),
  prevManifestHash: "c".repeat(64),
  formatVersion: 2,
  memberRoot: "d".repeat(64),
});
const goodWindow = {
  found: true,
  live: true,
  nativeOnly: false,
  allowedTargets: [],
  remainingTxs: 10n,
  remainingValue: 10n ** 18n,
  remainingBlocks: 5000n,
};

function fakeLib(over: Partial<AnchorSignerLib> = {}) {
  const calls: string[] = [];
  const lib: AnchorSignerLib = {
    async planEvmCall(req) {
      calls.push("plan");
      return { contract: req.to, windowCostUqor: 1n, data: req.data };
    },
    async sendEvmCall() {
      calls.push("send");
      return { txHash: "0xabc", block: "77" };
    },
    async readEvmWindow() {
      calls.push("window");
      return goodWindow;
    },
    windowNeedsRotation: () => ({ open: false, reason: "ok" }),
    async planWindowFor() {
      calls.push("planWindow");
      return { plan: { simulation: { status: "ok" } } };
    },
    async broadcastWindow() {
      calls.push("openWindow");
      return { code: 0, txHash: "W" };
    },
    ...over,
  };
  return { lib, calls };
}
const port = (lib: AnchorSignerLib, anchored: string | null = null) =>
  new SignerAnchorTx({
    lib,
    net: {},
    key,
    contract: CONTRACT,
    codeHashes: [`0x${"9".repeat(64)}`],
    anchoredHash: async () => anchored,
  });

describe("encoding", () => {
  it("one op is `anchor`, several are `anchorBatch`, and the selectors match the ABI", () => {
    const one = encodeAnchor([op(1)]);
    expect(one.slice(0, 10)).toBe(ANCHOR_SELECTOR);
    expect(decodeFunctionData({ abi: liroRoomsAbi, data: one }).functionName).toBe("anchor");
    const many = encodeAnchor([op(1), op(2)]);
    expect(many.slice(0, 10)).toBe(ANCHOR_BATCH_SELECTOR);
    const d = decodeFunctionData({ abi: liroRoomsAbi, data: many });
    expect(d.functionName).toBe("anchorBatch");
    expect((d.args?.[0] as unknown[]).length).toBe(2);
    expect(() => encodeAnchor([])).toThrow();
  });
});

describe("SignerAnchorTx", () => {
  it("plans, checks the window, sends, and returns the hash and block", async () => {
    const { lib, calls } = fakeLib();
    expect(await port(lib).submit([op(1)])).toMatchObject({ txHash: "0xabc", block: 77 });
    expect(calls).toEqual(["plan", "window", "send"]);
  });

  it("opens a window first when the current one does not cover the call, then plans again", async () => {
    const { lib, calls } = fakeLib({ windowNeedsRotation: () => ({ open: true, reason: "none" }) });
    await port(lib).submit([op(1), op(2)]);
    expect(calls).toEqual(["plan", "window", "planWindow", "openWindow", "plan", "send"]);
  });

  it("never sends what the node says would revert, and reports it as a revert", async () => {
    const { lib, calls } = fakeLib({
      async planEvmCall(req) {
        return {
          contract: req.to,
          windowCostUqor: 1n,
          data: req.data,
          wouldRevert: "not a relayer",
        };
      },
    });
    await expect(port(lib).submit([op(1)])).rejects.toMatchObject({ kind: "revert" });
    expect(calls).not.toContain("send");
  });

  it("classifies signer failures for the queue", async () => {
    const err = (code: string, message: string) => Object.assign(new Error(message), { code });
    const run = (e: unknown) =>
      port(
        fakeLib({
          async planEvmCall() {
            throw e;
          },
        }).lib,
      )
        .submit([op(1)])
        .catch((x: AnchorSubmitError) => x.kind);
    expect(await run(err("TX_REVERTED", "reverted"))).toBe("revert");
    expect(await run(err("CODEHASH_MISMATCH", "wrong release"))).toBe("revert");
    expect(
      await run(err("INVALID_ARGUMENT", "calldata is over 60000 bytes: split the batch")),
    ).toBe("too_large");
    expect(await run(err("NETWORK_UNAVAILABLE", "rpc down"))).toBe("unavailable");
  });

  it("a window that cannot be opened is a retryable failure, not a revert", async () => {
    const { lib } = fakeLib({
      windowNeedsRotation: () => ({ open: true, reason: "none" }),
      async planWindowFor() {
        return { plan: { simulation: { status: "refused", message: "insufficient funds" } } };
      },
    });
    await expect(port(lib).submit([op(1)])).rejects.toMatchObject({ kind: "unavailable" });
  });

  it("isAnchored compares the chain's hash with the op's, ignoring a 0x prefix and case", async () => {
    const { lib } = fakeLib();
    expect(await port(lib, `0x${"B".repeat(64)}`).isAnchored(op(1))).toBe(true);
    expect(await port(lib, "e".repeat(64)).isAnchored(op(1))).toBe(false);
    expect(await port(lib, null).isAnchored(op(1))).toBe(false);
  });

  it("returns the fee it paid, including a window it opened, and reports a window fee when the call then fails", async () => {
    const { lib } = fakeLib({
      windowNeedsRotation: () => ({ open: true, reason: "none" }),
      async planEvmCall(req) {
        return { contract: req.to, windowCostUqor: 9n, expectedFeeUqor: 4_000n, data: req.data };
      },
      async planWindowFor() {
        return { plan: { simulation: { status: "ok" } }, openFeeUqor: 21_000n };
      },
    });
    expect((await port(lib).submit([op(1)])).feeUqor).toBe(25_000);
    const failing = fakeLib({
      windowNeedsRotation: () => ({ open: true, reason: "none" }),
      async planWindowFor() {
        return { plan: { simulation: { status: "ok" } }, openFeeUqor: 21_000n };
      },
      async sendEvmCall() {
        throw Object.assign(new Error("rpc down"), { code: "NETWORK_UNAVAILABLE" });
      },
    });
    await expect(port(failing.lib).submit([op(1)])).rejects.toMatchObject({
      kind: "unavailable",
      spentUqor: 21_000,
    });
  });
});
