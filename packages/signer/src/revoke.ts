import { liroRoomsAbi, RUNTIME_CODE_HASHES } from "@liro/abi";
import { encodeFunctionData, type Hex } from "viem";
import { type Network, SignerError } from "./config.js";
import { planEvmCall, sendEvmCall } from "./evm-call.js";
import type { KeyHandle } from "./keystore/handle.js";
import { v2Addresses } from "./v2-addresses.js";

/**
 * `revoke-leaves`: step 1 of removing someone from a document (SPEC-CONTRACT-V2 §2.2). From the moment this is recorded the
 * leaf is refused for every epoch of the document; the re-keyed version that follows (step 2, an anchor) is what makes the
 * old version unreachable through Liro. The caller must be a GRANTOR or GUARDIAN of the room, or its admin: the contract
 * enforces it and the simulation reports it before anything is sent. A dry run by default.
 */
const HEX32 = /^(0x)?[0-9a-fA-F]{64}$/;
export const MAX_LEAVES_PER_CALL = 256;

export interface RevokeRequest {
  room: string;
  doc: string;
  leaves: string[];
}

const hex32 = (v: string, what: string): Hex => {
  if (!HEX32.test(v))
    throw new SignerError("INVALID_ARGUMENT", `${what} must be 64 hex characters`);
  return `0x${v.replace(/^0x/, "").toLowerCase()}` as Hex;
};

export function buildRevoke(req: RevokeRequest) {
  const room = hex32(req.room, "--room");
  const doc = hex32(req.doc, "--doc");
  if (req.leaves.length === 0)
    throw new SignerError("INVALID_ARGUMENT", "--leaves needs at least one leaf");
  if (req.leaves.length > MAX_LEAVES_PER_CALL) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `at most ${MAX_LEAVES_PER_CALL} leaves in one call: split the list`,
    );
  }
  const leaves = req.leaves.map((l, i) => hex32(l, `leaf ${i + 1}`));
  if (new Set(leaves).size !== leaves.length)
    throw new SignerError("INVALID_ARGUMENT", "a leaf is listed twice");
  if (leaves.some((l) => /^0x0{64}$/.test(l)))
    throw new SignerError("INVALID_ARGUMENT", "the zero leaf cannot be revoked");
  const data = encodeFunctionData({
    abi: liroRoomsAbi,
    functionName: "revokeLeaves",
    args: [room, doc, leaves],
  });
  return { room, doc, leaves, data };
}

const SELECTOR = encodeFunctionData({
  abi: liroRoomsAbi,
  functionName: "revokeLeaves",
  args: [`0x${"00".repeat(32)}`, `0x${"00".repeat(32)}`, []],
}).slice(0, 10);

export interface RevokeDeps {
  planCall?: typeof planEvmCall;
  sendCall?: typeof sendEvmCall;
}

export async function revokeLeaves(
  o: {
    net: Network;
    handle: KeyHandle;
    request: RevokeRequest;
    live: boolean;
    env?: NodeJS.ProcessEnv;
  },
  d: RevokeDeps = {},
) {
  const rooms = v2Addresses(o.net, o.env ?? process.env).rooms as Hex | undefined;
  if (!rooms) {
    throw new SignerError(
      "NOT_CONFIGURED",
      `no LiroRooms is known on ${o.net.profile ?? "this network"} (set LIRO_ROOMS_ADDRESS)`,
    );
  }
  const built = buildRevoke(o.request);
  const req = {
    net: o.net,
    handle: o.handle,
    to: rooms,
    data: built.data,
    codeHashes: [RUNTIME_CODE_HASHES.LiroRooms],
    allowedSelectors: [SELECTOR],
  };
  const plan = await (d.planCall ?? planEvmCall)(req);
  const report = {
    dryRun: !o.live,
    step: "revoke-leaves",
    contract: rooms,
    sender: o.handle.evmAddress.toLowerCase(),
    room: built.room,
    doc: built.doc,
    leaves: built.leaves,
    gasLimit: plan.gasLimit.toString(),
    expectedFeeUqor: plan.expectedFeeUqor.toString(),
    windowCostUqor: plan.windowCostUqor.toString(),
    wouldRevert: plan.wouldRevert ?? null,
    windowOk: plan.window.ok,
    windowProblems: plan.window.problems,
    // what this does and does not do, in the words the people affected will read
    meaning:
      "From the moment this is recorded on QoreChain the leaf is refused for every version of this document. Anything already downloaded stays readable to them. Anchor a re-keyed version next so the old one becomes unreachable through Liro.",
  };
  if (!o.live) return report;
  if (plan.wouldRevert) {
    throw new SignerError(
      "WOULD_REVERT",
      `the contract would refuse this: ${plan.wouldRevert}. Nothing was sent.`,
    );
  }
  const sent = await (d.sendCall ?? sendEvmCall)(req, plan, liroRoomsAbi);
  return {
    ...report,
    status: "removed (recorded on QoreChain)",
    txHash: sent.txHash,
    block: sent.block,
  };
}
