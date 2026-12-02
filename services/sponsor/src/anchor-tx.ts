// The real AnchorTxPort: `anchor` / `anchorBatch` calls sent from the sponsor's EVM account through the signer's call
// planner (pinned by code hash and selector, simulated first) under a scoped window the sponsor keeps open. The signer
// library is injected (`AnchorSignerLib`) so this unit is tested with fakes and never holds a key.
import { liroRoomsAbi } from "@liro/abi";
import { safeMessage, scrubUrls } from "@liro/service-kit";
import { encodeFunctionData, type Hex, toFunctionSelector } from "viem";
import type { SponsorKey } from "./adapters.js";
import { type AnchorOp, AnchorSubmitError, type AnchorTxPort } from "./anchor.js";

export const ANCHOR_SELECTOR = toFunctionSelector(
  "anchor((bytes32,bytes32,uint64,bytes32,bytes32,uint8,bytes32))",
);
export const ANCHOR_BATCH_SELECTOR = toFunctionSelector(
  "anchorBatch((bytes32,bytes32,uint64,bytes32,bytes32,uint8,bytes32)[])",
);

export const ANCHOR_RECEIPTS_SELECTOR = toFunctionSelector(
  "anchorReceipts(bytes32,bytes32,uint32,uint64,uint64)",
);

interface PlanLike {
  contract: string;
  windowCostUqor: bigint;
  /** What the call is expected to cost in fees at today's price. */
  expectedFeeUqor?: bigint;
  wouldRevert?: string;
  data: string;
}
interface WindowLike {
  found: boolean;
  live: boolean;
  nativeOnly: boolean;
  allowedTargets: string[];
  remainingTxs: bigint;
  remainingValue: bigint;
  remainingBlocks: bigint;
}

/** The slice of `@liro/signer` this adapter uses (names and shapes as exported there). */
export interface AnchorSignerLib {
  planEvmCall(req: {
    net: unknown;
    handle: SponsorKey;
    to: Hex;
    data: Hex;
    codeHashes: readonly string[];
    allowedSelectors: readonly string[];
  }): Promise<PlanLike>;
  sendEvmCall(
    req: {
      net: unknown;
      handle: SponsorKey;
      to: Hex;
      data: Hex;
      codeHashes: readonly string[];
      allowedSelectors: readonly string[];
    },
    plan: PlanLike,
  ): Promise<{ txHash: string; block: string }>;
  readEvmWindow(net: unknown, address: string): Promise<WindowLike>;
  windowNeedsRotation(
    window: WindowLike,
    next: readonly PlanLike[],
  ): { open: boolean; reason: string };
  planWindowFor(req: { net: unknown; handle: SponsorKey; plans: readonly PlanLike[] }): Promise<{
    plan: { simulation: { status: string; message?: string } };
    /** What opening costs in uqor (a native transaction). */
    openFeeUqor?: bigint;
  }>;
  broadcastWindow(
    req: { net: unknown; handle: SponsorKey },
    plan: unknown,
  ): Promise<{ code: number; txHash: string }>;
}

export interface SignerAnchorTxOptions {
  lib: AnchorSignerLib;
  net: unknown;
  key: SponsorKey & { evmAddress: string };
  contract: Hex;
  /** keccak256 hashes of the contract releases this sponsor will call (a set). */
  codeHashes: readonly string[];
  /** Whether the chain already holds this manifest at this epoch (read-only). */
  anchoredHash(roomId: string, docId: string, epoch: string): Promise<string | null>;
}

const hex32 = (h: string): Hex => `0x${h}`;
const tuple = (o: AnchorOp) => ({
  roomId: hex32(o.roomId),
  docId: hex32(o.docId),
  epoch: BigInt(o.epoch),
  manifestHash: hex32(o.manifestHash),
  prevManifestHash: hex32(o.prevManifestHash),
  formatVersion: o.formatVersion,
  memberRoot: hex32(o.memberRoot),
});

/** The arguments of `anchorReceipts`: the root already commits the count (see the envelope's receipt format). */
export interface ReceiptsAnchorCall {
  /** 64 lowercase hex. */
  roomId: string;
  root: string;
  count: number;
  fromTs: bigint;
  toTs: bigint;
}

export function encodeAnchorReceipts(c: ReceiptsAnchorCall): Hex {
  return encodeFunctionData({
    abi: liroRoomsAbi,
    functionName: "anchorReceipts",
    args: [hex32(c.roomId), hex32(c.root), c.count, c.fromTs, c.toTs],
  });
}

export function encodeAnchor(ops: readonly AnchorOp[]): Hex {
  if (ops.length === 0) throw new RangeError("no ops to anchor");
  return ops.length === 1
    ? encodeFunctionData({
        abi: liroRoomsAbi,
        functionName: "anchor",
        args: [tuple(ops[0] as AnchorOp)],
      })
    : encodeFunctionData({
        abi: liroRoomsAbi,
        functionName: "anchorBatch",
        args: [ops.map(tuple)],
      });
}

/** What kind of failure a signer error is, for the queue's retry logic. */
function classify(e: unknown): AnchorSubmitError {
  const code = (e as { code?: string }).code ?? "";
  const msg = safeMessage(e, 200);
  if (e instanceof AnchorSubmitError) return e;
  if (code === "WOULD_REVERT" || code === "TX_REVERTED")
    return new AnchorSubmitError("revert", msg);
  if (code === "CALL_NOT_ALLOWED" || code === "CODEHASH_MISMATCH") {
    // a configuration problem, not something a retry fixes: fail loudly rather than loop
    return new AnchorSubmitError("revert", msg);
  }
  if (/calldata is over|too large|split the batch|403/i.test(msg)) {
    return new AnchorSubmitError("too_large", msg);
  }
  return new AnchorSubmitError("unavailable", msg);
}

export class SignerAnchorTx implements AnchorTxPort {
  constructor(private readonly o: SignerAnchorTxOptions) {}

  private req(data: Hex) {
    return {
      net: this.o.net,
      handle: this.o.key,
      to: this.o.contract,
      data,
      codeHashes: this.o.codeHashes,
      allowedSelectors: [ANCHOR_SELECTOR, ANCHOR_BATCH_SELECTOR, ANCHOR_RECEIPTS_SELECTOR],
    };
  }

  async submit(ops: AnchorOp[]): Promise<{ txHash: string; block: number; feeUqor: number }> {
    return this.run(encodeAnchor(ops));
  }

  /** Anchors the root of a batch of access receipts (the sponsor holds RELAYER in the room). */
  async anchorReceipts(
    c: ReceiptsAnchorCall,
  ): Promise<{ txHash: string; block: number; feeUqor: number }> {
    return this.run(encodeAnchorReceipts(c));
  }

  private async run(data: Hex): Promise<{ txHash: string; block: number; feeUqor: number }> {
    let opened = 0; // fees spent on opening a window, counted even when the call itself then fails
    let plan: PlanLike | undefined;
    try {
      const req = this.req(data);
      plan = await this.o.lib.planEvmCall(req);
      if (plan.wouldRevert) throw new AnchorSubmitError("revert", plan.wouldRevert.slice(0, 200));
      // The window is re-read before every decision (a rotation or an earlier tx may have changed it); one writer, so
      // nothing else spends it between this read and the send.
      const window = await this.o.lib.readEvmWindow(this.o.net, this.o.key.address);
      const verdict = this.o.lib.windowNeedsRotation(window, [plan]);
      if (verdict.open) {
        const open = await this.o.lib.planWindowFor({
          net: this.o.net,
          handle: this.o.key,
          plans: [plan],
        });
        if (open.plan.simulation.status === "refused") {
          throw new AnchorSubmitError(
            "unavailable",
            `the window cannot be opened: ${scrubUrls(open.plan.simulation.message ?? "refused").slice(0, 160)}`,
          );
        }
        const res = await this.o.lib.broadcastWindow(
          { net: this.o.net, handle: this.o.key },
          open.plan,
        );
        opened = Number(open.openFeeUqor ?? 0n);
        if (res.code !== 0)
          throw new AnchorSubmitError(
            "unavailable",
            `the window open was rejected (code ${res.code})`,
          );
        plan = await this.o.lib.planEvmCall(req); // the plan carries the window check: plan again under the new window
        if (plan.wouldRevert) throw new AnchorSubmitError("revert", plan.wouldRevert.slice(0, 200));
      }
      const sent = await this.o.lib.sendEvmCall(req, plan);
      return {
        txHash: sent.txHash,
        block: Number(sent.block),
        feeUqor: opened + Number(plan.expectedFeeUqor ?? plan.windowCostUqor),
      };
    } catch (e) {
      const c = classify(e);
      // A transaction that was mined and reverted spent its fee: that is exactly the failure a budget has to bound.
      const reverted = (e as { code?: string }).code === "TX_REVERTED" && plan !== undefined;
      const spent =
        (c.spentUqor ?? 0) +
        opened +
        (reverted ? Number(plan?.expectedFeeUqor ?? plan?.windowCostUqor ?? 0n) : 0);
      throw spent > 0 && spent !== c.spentUqor
        ? new AnchorSubmitError(c.kind, c.message, spent)
        : c;
    }
  }

  async isAnchored(op: AnchorOp): Promise<boolean> {
    const h = await this.o.anchoredHash(op.roomId, op.docId, op.epoch);
    return h !== null && h.toLowerCase().replace(/^0x/, "") === op.manifestHash;
  }
}
