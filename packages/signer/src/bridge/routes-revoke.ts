import { liroRoomsAbi } from "@liro/abi";
import { encodeFunctionData } from "viem";
import { assertSendAllowed, SignerError } from "../config.js";
import { planEvmCall, sendEvmCall } from "../evm-call.js";
import { broadcastWindow, planWindowFor } from "../window-plan.js";
import { type CallDeps, confirmedCall } from "./confirmed-call.js";
import { type KeyRoute, reqBytes, reqString } from "./routes.js";

/**
 * `revoke` (SPEC-BRIDGE §6.9a): step 1 of removing someone from a document. The leaves to revoke are the page's request, but
 * what the terminal says is derived here: the room, the document's short id, every leaf (short form), and, in plain words,
 * what this does and does not do. From the moment it is recorded the leaf is refused for every version of the document;
 * anything already downloaded stays readable to the person removed; the re-keyed version (step 2, `anchor`) is what makes
 * the old one unreachable through Liro. The caller must be a grantor, guardian or admin of the room: the simulation refuses
 * the call otherwise, before anyone is asked.
 */
const HEX32 = /^[0-9a-f]{64}$/;
const MAX_LEAVES = 256;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

const REAL: CallDeps = {
  planCall: planEvmCall,
  sendCall: sendEvmCall,
  planWindow: planWindowFor,
  openWindow: broadcastWindow,
};
const SELECTOR = encodeFunctionData({
  abi: liroRoomsAbi,
  functionName: "revokeLeaves",
  args: [`0x${"00".repeat(32)}`, `0x${"00".repeat(32)}`, []],
}).slice(0, 10);

function reqHex32(b: Record<string, unknown>, name: string): Uint8Array {
  const v = reqString(b, name, 64);
  if (!HEX32.test(v)) throw new SignerError("BAD_PARAMS", `${name} must be 64 hex characters`);
  return Uint8Array.from(Buffer.from(v, "hex"));
}

export function createRevokeRoute(deps: CallDeps = REAL): KeyRoute {
  return {
    fields: ["room", "doc", "leaves"],
    async run(ctx, b) {
      const room = reqHex32(b, "room");
      const doc = reqHex32(b, "doc");
      const raw = b.leaves;
      if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_LEAVES) {
        throw new SignerError(
          "BAD_PARAMS",
          `leaves must be a list of 1 to ${MAX_LEAVES} hex leaves`,
        );
      }
      const leaves = raw.map((_l, i) => reqHex32({ l: raw[i] }, "l"));
      if (new Set(leaves.map(hex)).size !== leaves.length)
        throw new SignerError("BAD_PARAMS", "a leaf is listed twice");
      if (leaves.some((l) => l.every((x) => x === 0)))
        throw new SignerError("BAD_PARAMS", "the zero leaf cannot be revoked");
      const chain = await ctx.chain();
      const net = ctx.net();
      const handle = ctx.ks.handle;
      assertSendAllowed();
      if (!handle.canSendOn(net.profile ?? "diana")) {
        throw new SignerError(
          "SEND_NOT_ALLOWED",
          `this keystore may not send on ${net.profile ?? "diana"}: run keys allow-send`,
        );
      }
      const recheck = async () => {
        const { contract } = chain;
        if (
          contract.codeHash === null ||
          !contract.pinnedCodeHashes.some(
            (h) => h.toLowerCase() === contract.codeHash?.toLowerCase(),
          )
        ) {
          throw new SignerError(
            "CODEHASH_MISMATCH",
            contract.codeHashError ??
              "the contract at the configured address is not the pinned LiroRooms",
          );
        }
        if (!(await chain.reader.room(room)))
          throw new SignerError("NOT_A_RECIPIENT", "there is no such room on this contract");
      };
      const readBack = async () =>
        chain.revokedAt ? (await chain.revokedAt(room, doc, leaves)).map((t) => t > 0n) : undefined;
      const data = encodeFunctionData({
        abi: liroRoomsAbi,
        functionName: "revokeLeaves",
        args: [`0x${hex(room)}`, `0x${hex(doc)}`, leaves.map((l) => `0x${hex(l)}` as const)],
      });
      const call = await confirmedCall({
        ctx,
        deps,
        chain,
        data,
        selector: SELECTOR,
        what: "revocation",
        title: "remove someone from a document",
        recheck,
        alreadyDone: async () => (await readBack())?.every(Boolean) === true,
        lines: (plan, windowLine) => [
          `account       ${handle.address}`,
          `room          ${hex(room)}`,
          `document      ${hex(doc).slice(0, 8)}  (full id ${hex(doc)})`,
          `leaves        ${leaves.length}: ${leaves
            .slice(0, 16)
            .map((l) => hex(l).slice(0, 16))
            .join(", ")}${leaves.length > 16 ? `, and ${leaves.length - 16} more` : ""}`,
          `contract      0x${hex(chain.contract.address)} on ${chain.expected.chainId}`,
          `fee           about ${plan.expectedFeeUqor} uqor, at most ${plan.windowCostUqor} uqor`,
          windowLine,
          "from the moment this is recorded these leaves are refused for every version of the document",
          "anything already downloaded stays readable to them; a new, re-keyed version is what makes the old one unreachable",
        ],
      });
      const recorded = await readBack();
      return {
        status:
          recorded === undefined
            ? "sent"
            : recorded.every(Boolean)
              ? "removed (recorded on QoreChain)"
              : "pending",
        ...(call.sent ? { txHash: call.sent.txHash, block: call.sent.block } : {}),
        ...(call.windowOpened ? { windowTxHash: call.windowOpened } : {}),
        attempts: call.attempts,
        ...(recorded ? { recorded } : {}),
        meaning:
          "Removed: recorded on QoreChain. Until a new, re-keyed version is recorded they can still fetch the old one through Liro; anything they already downloaded stays readable to them.",
      };
    },
  };
}

export const REVOKE_ROUTES: Record<string, KeyRoute> = {
  "/v2/revoke": createRevokeRoute(),
};
