import { liroRoomsAbi } from "@liro/abi";
import { encodeFunctionData } from "viem";
import { assertSendAllowed, SignerError } from "../config.js";
import { planEvmCall, sendEvmCall } from "../evm-call.js";
import { broadcastWindow, planWindowFor } from "../window-plan.js";
import { type CallDeps, confirmedCall } from "./confirmed-call.js";
import { type KeyRoute, reqBytes } from "./routes.js";
import { assertContinues, assertRoomAndUploader } from "./routes-seal.js";
import type { SignedManifest } from "./seal-store.js";

/**
 * `anchor` (SPEC-BRIDGE §6.6): publish manifest hashes this bridge signed. The page names the manifest hash(es) and nothing
 * else, and the bridge anchors only manifests it signed in this run, with the room, document, version, previous hash and
 * member root taken from its own record: the page cannot make the account anchor an arbitrary hash. One hash is one
 * `anchor`; several (up to the contract's batch limit, all in one room) are one `anchorBatch`, all-or-nothing, which is how a
 * removal re-keys many documents at once. The call goes through the same pinned-code, allow-listed-selector path as every
 * contract call, is read back afterwards (the chain must now hold exactly what was signed), and is retried a bounded number
 * of times if the node cannot be reached, after checking that an earlier attempt did not already land.
 */
export type AnchorDeps = CallDeps;

const REAL: AnchorDeps = {
  planCall: planEvmCall,
  sendCall: sendEvmCall,
  planWindow: planWindowFor,
  openWindow: broadcastWindow,
};

export const MAX_BATCH = 64;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const Z = `0x${"00".repeat(32)}` as const;
const OP0 = {
  roomId: Z,
  docId: Z,
  epoch: 0n,
  manifestHash: Z,
  prevManifestHash: Z,
  formatVersion: 2,
  memberRoot: Z,
};
const ANCHOR_SELECTOR = encodeFunctionData({
  abi: liroRoomsAbi,
  functionName: "anchor",
  args: [OP0],
}).slice(0, 10);
const BATCH_SELECTOR = encodeFunctionData({
  abi: liroRoomsAbi,
  functionName: "anchorBatch",
  args: [[OP0]],
}).slice(0, 10);

const opOf = (rec: SignedManifest) => ({
  roomId: `0x${hex(rec.room)}` as const,
  docId: `0x${hex(rec.docId)}` as const,
  epoch: rec.epoch,
  manifestHash: `0x${hex(rec.manifestHash)}` as const,
  prevManifestHash: `0x${hex(rec.prevManifestHash)}` as const,
  formatVersion: 2,
  memberRoot: `0x${hex(rec.memberRoot)}` as const,
});

export function createAnchorRoute(deps: AnchorDeps = REAL): KeyRoute {
  return {
    fields: ["manifestHash", "manifestHashes"],
    async run(ctx, b) {
      if ((b.manifestHash === undefined) === (b.manifestHashes === undefined)) {
        throw new SignerError("BAD_PARAMS", "give exactly one of manifestHash or manifestHashes");
      }
      const hashes =
        b.manifestHash !== undefined
          ? [reqBytes(b, "manifestHash", 32)]
          : (() => {
              const v = b.manifestHashes;
              if (!Array.isArray(v) || v.length === 0 || v.length > MAX_BATCH) {
                throw new SignerError(
                  "BAD_PARAMS",
                  `manifestHashes must be a list of 1 to ${MAX_BATCH} hashes`,
                );
              }
              return v.map((h) => reqBytes({ h }, "h", 32));
            })();
      if (new Set(hashes.map(hex)).size !== hashes.length)
        throw new SignerError("BAD_PARAMS", "a manifest hash is listed twice");
      const recs = hashes.map((h) => {
        const r = ctx.signed.get(ctx.sessionId, h);
        if (!r) {
          throw new SignerError(
            "NOT_SIGNED_HERE",
            "this bridge did not sign that manifest in this run, so it will not publish it",
          );
        }
        return r;
      });
      const room = recs[0]?.room as Uint8Array;
      if (recs.some((r) => hex(r.room) !== hex(room))) {
        throw new SignerError(
          "BAD_PARAMS",
          "a batch is for one room: these manifests are for different rooms",
        );
      }
      if (new Set(recs.map((r) => hex(r.docId))).size !== recs.length) {
        throw new SignerError("BAD_PARAMS", "a batch has one manifest per document");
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
      const recheck = async () => {
        const nowSec = BigInt(Math.floor(ctx.now().getTime() / 1000));
        await assertRoomAndUploader(chain, room, me, nowSec);
        for (const rec of recs) {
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
        }
      };
      const readBack = async () =>
        Promise.all(
          recs.map(async (rec) => {
            const doc = await chain.reader.getDocument(rec.room, rec.docId);
            return doc
              ? hex(doc.manifestHash) === hex(rec.manifestHash) && doc.epoch === rec.epoch
              : ("pending" as const);
          }),
        );
      const single = recs.length === 1;
      const data = single
        ? encodeFunctionData({
            abi: liroRoomsAbi,
            functionName: "anchor",
            args: [opOf(recs[0] as SignedManifest)],
          })
        : encodeFunctionData({
            abi: liroRoomsAbi,
            functionName: "anchorBatch",
            args: [recs.map(opOf)],
          });

      const call = await confirmedCall({
        ctx,
        deps,
        chain,
        data,
        selector: single ? ANCHOR_SELECTOR : BATCH_SELECTOR,
        what: "anchor",
        title: single
          ? "anchor a document on the chain"
          : `anchor ${recs.length} documents on the chain, all or none`,
        recheck,
        alreadyDone: async () => (await readBack()).every((m) => m === true),
        lines: (plan, windowLine) => [
          `account       ${me}`,
          `room          ${hex(room)}`,
          ...recs
            .slice(0, 16)
            .map(
              (rec) =>
                `document      ${hex(rec.docId).slice(0, 8)}  (full id ${hex(rec.docId)}, version ${rec.epoch}, manifest ${hex(rec.manifestHash).slice(0, 16)})`,
            ),
          ...(recs.length > 16 ? [`              and ${recs.length - 16} more documents`] : []),
          "              (every manifest was signed by this bridge in this run)",
          `contract      0x${hex(chain.contract.address)} on ${chain.expected.chainId}`,
          `fee           about ${plan.expectedFeeUqor} uqor, at most ${plan.windowCostUqor} uqor${single ? "" : "; one transaction: if any document is refused none is recorded"}`,
          windowLine,
          "this publishes the documents' manifest hashes: anyone can then see that they exist",
        ],
      });
      // read it back: the chain must now hold exactly what was signed
      const matches = await readBack();
      const mismatch = matches.some((m) => m === false);
      return {
        ...(call.sent ? { txHash: call.sent.txHash, block: call.sent.block } : {}),
        ...(call.windowOpened ? { windowTxHash: call.windowOpened } : {}),
        attempts: call.attempts,
        ...(call.recordedByEarlierAttempt
          ? { note: "an earlier attempt had already been recorded; nothing was resent" }
          : {}),
        ...(single
          ? { anchoredMatches: matches[0] }
          : {
              anchoredMatches: mismatch
                ? false
                : matches.every((m) => m === true)
                  ? true
                  : "pending",
              perDocument: matches,
            }),
        ...(mismatch ? { note: "a different version was recorded for a document" } : {}),
      };
    },
  };
}

export const ANCHOR_ROUTES: Record<string, KeyRoute> = {
  "/v2/anchor": createAnchorRoute(),
};
