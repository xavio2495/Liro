import { liroRoomsAbi } from "@liro/abi";
import { encodeFunctionData, type Hex } from "viem";
import { assertSendAllowed, SignerError } from "../config.js";
import { planEvmCall, sendEvmCall } from "../evm-call.js";
import { broadcastWindow, planWindowFor } from "../window-plan.js";
import { type KeyRoute, reqBytes } from "./routes.js";
import { assertContinues, assertRoomAndUploader } from "./routes-seal.js";

/**
 * `anchor` (SPEC-BRIDGE §6.6): publish a manifest hash this bridge signed. The page names ONE thing, the manifest hash, and
 * the bridge anchors only a manifest it signed in this run, with the room, document, version, previous hash and member
 * root taken from its own record: the page cannot make the account anchor an arbitrary hash. The call goes through the same
 * pinned-code, allow-listed-selector path as every other contract call (simulated first, refused if it would revert), uses
 * the account's EVM window and opens one when it is too small (the prompt says so), and is read back afterwards: the chain
 * must now hold exactly the hash that was signed, and the answer says whether it does.
 */
export interface AnchorDeps {
  planCall: typeof planEvmCall;
  sendCall: typeof sendEvmCall;
  planWindow: typeof planWindowFor;
  openWindow: typeof broadcastWindow;
}

const REAL: AnchorDeps = {
  planCall: planEvmCall,
  sendCall: sendEvmCall,
  planWindow: planWindowFor,
  openWindow: broadcastWindow,
};

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const ANCHOR_SELECTOR = (() =>
  encodeFunctionData({
    abi: liroRoomsAbi,
    functionName: "anchor",
    args: [
      {
        roomId: `0x${"00".repeat(32)}`,
        docId: `0x${"00".repeat(32)}`,
        epoch: 0n,
        manifestHash: `0x${"00".repeat(32)}`,
        prevManifestHash: `0x${"00".repeat(32)}`,
        formatVersion: 2,
        memberRoot: `0x${"00".repeat(32)}`,
      },
    ],
  }).slice(0, 10))();

export function createAnchorRoute(deps: AnchorDeps = REAL): KeyRoute {
  return {
    fields: ["manifestHash"],
    async run(ctx, b) {
      const manifestHash = reqBytes(b, "manifestHash", 32);
      const rec = ctx.signed.get(ctx.sessionId, manifestHash);
      if (!rec) {
        throw new SignerError(
          "NOT_SIGNED_HERE",
          "this bridge did not sign that manifest in this run, so it will not publish it",
        );
      }
      const chain = await ctx.chain();
      const net = ctx.net();
      const handle = ctx.ks.handle;
      const me = handle.address;
      // sending needs everything the CLI needs, BEFORE anyone is asked anything
      assertSendAllowed();
      if (!handle.canSendOn(net.profile ?? "diana")) {
        throw new SignerError(
          "SEND_NOT_ALLOWED",
          `this keystore may not send on ${net.profile ?? "diana"}: run keys allow-send`,
        );
      }
      const check = async () => {
        const nowSec = BigInt(Math.floor(ctx.now().getTime() / 1000));
        await assertRoomAndUploader(chain, rec.room, me, nowSec);
        if (rec.epoch > 0n) {
          await assertContinues(chain, rec.room, {
            epoch: rec.epoch,
            docId: rec.docId,
            prevManifestHash: rec.prevManifestHash,
            docNonce: new Uint8Array(16),
          });
        } else if (await chain.reader.getDocument(rec.room, rec.docId)) {
          throw new SignerError("WRONG_EPOCH", "this document is already anchored in this room");
        }
      };
      await check();

      const data = encodeFunctionData({
        abi: liroRoomsAbi,
        functionName: "anchor",
        args: [
          {
            roomId: `0x${hex(rec.room)}`,
            docId: `0x${hex(rec.docId)}`,
            epoch: rec.epoch,
            manifestHash: `0x${hex(rec.manifestHash)}`,
            prevManifestHash: `0x${hex(rec.prevManifestHash)}`,
            formatVersion: 2,
            memberRoot: `0x${hex(rec.memberRoot)}`,
          },
        ],
      });
      const req = {
        net,
        handle,
        to: `0x${hex(chain.contract.address)}` as Hex,
        data,
        codeHashes: chain.contract.pinnedCodeHashes,
        allowedSelectors: [ANCHOR_SELECTOR],
      };
      let plan = await deps.planCall(req);
      if (plan.wouldRevert) {
        throw new SignerError(
          "WOULD_REVERT",
          `the contract would refuse this anchor: ${plan.wouldRevert}. Nothing was sent.`,
        );
      }
      const windowPlan = plan.window.ok
        ? undefined
        : await deps.planWindow({ net, handle, plans: [plan] });
      if (windowPlan && windowPlan.plan.simulation.status === "refused") {
        throw new SignerError(
          "TX_WOULD_FAIL",
          `the window cannot be opened: ${windowPlan.plan.simulation.message}`,
        );
      }

      await ctx.confirm({
        title: "anchor a document on the chain",
        lines: [
          `account       ${me}`,
          `room          ${hex(rec.room)}`,
          `document      ${hex(rec.docId).slice(0, 8)}  (full id ${hex(rec.docId)}, version ${rec.epoch})`,
          `manifest      ${hex(rec.manifestHash).slice(0, 16)}  (signed by this bridge in this run)`,
          `contract      0x${hex(chain.contract.address)} on ${chain.expected.chainId}`,
          `fee           about ${plan.expectedFeeUqor} uqor, at most ${plan.windowCostUqor} uqor`,
          windowPlan
            ? `window        ${plan.window.live ? "!! your live EVM window is too small and will be REPLACED (what is left in it is discarded)" : "your EVM window will be opened"}: ${windowPlan.need.maxTxs} transaction(s), up to ${windowPlan.need.maxValueUqor} uqor, ${windowPlan.blocks} blocks, costing about ${windowPlan.openFeeUqor} uqor`
            : "window        your EVM window is large enough",
          "this publishes the document's manifest hash: anyone can then see that it exists",
        ],
      });

      // the person may have taken a while: the facts are judged again, now
      await check();
      let windowOpened: string | undefined;
      // once the window transaction is sent, any later failure must say so: a window was opened (or replaced) and its fee
      // is spent, whatever happens to the anchor itself
      // codes that mean nothing was broadcast; a mined revert WAS sent; anything else is not known
      const NOT_BROADCAST = new Set([
        "WOULD_REVERT",
        "TX_WOULD_FAIL",
        "WINDOW_NOT_READY",
        "SEND_NOT_ALLOWED",
        "CODEHASH_MISMATCH",
        "INVALID_ARGUMENT",
      ]);
      const afterWindow = (err: unknown): never => {
        if (windowOpened === undefined) throw err;
        const code = err instanceof SignerError ? err.code : "UNKNOWN";
        const message = err instanceof Error ? err.message : String(err);
        const fate =
          code === "TX_REVERTED"
            ? "the anchor WAS sent: it was mined and reverted, and its fee is spent too."
            : NOT_BROADCAST.has(code)
              ? "the anchor was not sent."
              : "whether the anchor was sent is not known: check the chain before trying again.";
        throw new SignerError(
          code,
          `${message} Your EVM window WAS opened first by transaction ${windowOpened} (fee about ${windowPlan?.openFeeUqor} uqor, already spent); ${fate}`,
        );
      };
      try {
        if (windowPlan) {
          const w = await deps.openWindow({ net, handle }, windowPlan.plan);
          windowOpened = w.txHash;
          plan = await deps.planCall(req); // the window changed what the call can do: plan it again
          if (plan.wouldRevert) {
            throw new SignerError(
              "WOULD_REVERT",
              `the contract would refuse this anchor: ${plan.wouldRevert}. Nothing was sent.`,
            );
          }
        }
        var sent = await deps.sendCall(req, plan, liroRoomsAbi);
      } catch (err) {
        return afterWindow(err);
      }
      // read it back: the chain must now hold exactly the manifest that was signed
      const doc = await chain.reader.getDocument(rec.room, rec.docId);
      const anchoredMatches = doc
        ? hex(doc.manifestHash) === hex(rec.manifestHash) && doc.epoch === rec.epoch
        : "pending";
      return {
        txHash: sent.txHash,
        block: sent.block,
        ...(windowOpened ? { windowTxHash: windowOpened } : {}),
        anchoredMatches,
        ...(anchoredMatches === false
          ? { note: "a different version was recorded for this document" }
          : {}),
      };
    },
  };
}

export const ANCHOR_ROUTES: Record<string, KeyRoute> = {
  "/v2/anchor": createAnchorRoute(),
};
