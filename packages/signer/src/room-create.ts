import { liroRoomsAbi, RUNTIME_CODE_HASHES } from "@liro/abi";
import { qorToEvm } from "@qorechain/sdk";
import {
  encodeAbiParameters,
  encodeFunctionData,
  type Hex,
  isAddress,
  keccak256,
  toHex,
} from "viem";
import { evmPublicClient } from "./clients.js";
import { type Network, SignerError } from "./config.js";
import { chainFor } from "./evm.js";
import { planEvmCall, sendEvmCall } from "./evm-call.js";
import type { KeyHandle } from "./keystore/handle.js";
import { v2Addresses } from "./v2-addresses.js";

/**
 * `create-room`: create a V2 room on the deployed LiroRooms (SPEC-CONTRACT-V2 §2). A dry run by default; a broadcast goes
 * through the same pinned-code, allow-listed-selector path as every contract call (simulated first, refused if it would
 * revert, needs the account's EVM window scoped to LiroRooms). The room id is derived from the sender and a salt made from a
 * label, so the same label from the same account is the same room and can be created only once.
 */
const MAX_HOLDERS = 16;
const MAX_DELAY_SECONDS = 30n * 86_400n;
const USER_FLAGS = 127;

export interface RoomRequest {
  label: string;
  admin: string;
  delaySeconds: bigint;
  flags: number;
  uploaders: string[];
  grantors: string[];
  guardians: string[];
  relayers: string[];
}

/** A 0x address from a 0x or a qor1 form (checksum respected when mixed case). */
export function toEvmAddress(a: string): Hex {
  const v = a.trim();
  if (/^qor1[a-z0-9]{38}$/.test(v)) return qorToEvm(v) as Hex;
  if (!isAddress(v, { strict: true })) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `${JSON.stringify(v.slice(0, 50))} is not a 0x address (checksum) or a qor1 address`,
    );
  }
  return v.toLowerCase() as Hex;
}

export function roomSalt(label: string): Hex {
  if (label.length === 0 || label.length > 64 || /[\u0000-\u001f\u007f]/u.test(label)) {
    throw new SignerError("INVALID_ARGUMENT", "--label is 1 to 64 printable characters");
  }
  return keccak256(toHex(label));
}

export function roomIdOf(evmChainId: number, rooms: Hex, sender: Hex, salt: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: "uint256" }, { type: "address" }, { type: "address" }, { type: "bytes32" }],
      [BigInt(evmChainId), rooms, sender, salt],
    ),
  );
}

export function buildCreateRoom(req: RoomRequest, rooms: Hex, evmChainId: number, sender: Hex) {
  if (req.delaySeconds < 0n || req.delaySeconds > MAX_DELAY_SECONDS) {
    throw new SignerError("INVALID_ARGUMENT", "--delay is at most 30 days (2592000 seconds)");
  }
  if (!Number.isInteger(req.flags) || req.flags < 0 || req.flags > USER_FLAGS) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `--flags is a number from 0 to ${USER_FLAGS} (user flags only)`,
    );
  }
  const lists = {
    uploaders: req.uploaders.map(toEvmAddress),
    grantors: req.grantors.map(toEvmAddress),
    guardians: req.guardians.map(toEvmAddress),
    relayers: req.relayers.map(toEvmAddress),
  };
  for (const [k, v] of Object.entries(lists)) {
    if (v.length > MAX_HOLDERS)
      throw new SignerError("INVALID_ARGUMENT", `at most ${MAX_HOLDERS} ${k} at creation`);
  }
  if ((req.flags & 32) !== 0 && lists.uploaders.length > 0) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "a drop room (ANON_DROP, flag 32) starts with no uploader",
    );
  }
  const salt = roomSalt(req.label);
  const admin = toEvmAddress(req.admin);
  const data = encodeFunctionData({
    abi: liroRoomsAbi,
    functionName: "createRoom",
    args: [
      salt,
      admin,
      req.delaySeconds,
      req.flags,
      lists.uploaders,
      lists.grantors,
      lists.guardians,
      lists.relayers,
    ],
  });
  return { salt, admin, data, roomId: roomIdOf(evmChainId, rooms, sender, salt), ...lists };
}

const SELECTOR = encodeFunctionData({
  abi: liroRoomsAbi,
  functionName: "createRoom",
  args: [
    `0x${"00".repeat(32)}`,
    "0x0000000000000000000000000000000000000001",
    0n,
    0,
    [],
    [],
    [],
    [],
  ],
}).slice(0, 10);

export interface CreateRoomDeps {
  planCall?: typeof planEvmCall;
  sendCall?: typeof sendEvmCall;
  roomExists?: (net: Network, rooms: Hex, roomId: Hex) => Promise<boolean>;
}

async function viaRpcRoomExists(net: Network, rooms: Hex, roomId: Hex): Promise<boolean> {
  const r = (await evmPublicClient(net, chainFor(net)).readContract({
    address: rooms,
    abi: liroRoomsAbi,
    functionName: "getRoom",
    args: [roomId],
  })) as readonly [string, ...unknown[]];
  return !/^0x0{40}$/i.test(r[0]);
}

export async function createRoom(
  o: {
    net: Network;
    handle: KeyHandle;
    request: RoomRequest;
    live: boolean;
    env?: NodeJS.ProcessEnv;
  },
  d: CreateRoomDeps = {},
) {
  const rooms = v2Addresses(o.net, o.env ?? process.env).rooms as Hex | undefined;
  if (!rooms) {
    throw new SignerError(
      "NOT_CONFIGURED",
      `no LiroRooms is known on ${o.net.profile ?? "this network"} (set LIRO_ROOMS_ADDRESS)`,
    );
  }
  const sender = o.handle.evmAddress.toLowerCase() as Hex;
  const built = buildCreateRoom(o.request, rooms, o.net.evmChainId ?? 9800, sender);
  if (await (d.roomExists ?? viaRpcRoomExists)(o.net, rooms, built.roomId)) {
    throw new SignerError(
      "ROOM_EXISTS",
      `room ${built.roomId} already exists: the same label from the same account is the same room`,
    );
  }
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
    contract: rooms,
    sender,
    roomId: built.roomId,
    label: o.request.label,
    admin: built.admin,
    delaySeconds: o.request.delaySeconds.toString(),
    flags: o.request.flags,
    uploaders: built.uploaders,
    grantors: built.grantors,
    guardians: built.guardians,
    relayers: built.relayers,
    gasLimit: plan.gasLimit.toString(),
    expectedFeeUqor: plan.expectedFeeUqor.toString(),
    windowCostUqor: plan.windowCostUqor.toString(),
    wouldRevert: plan.wouldRevert ?? null,
    windowOk: plan.window.ok,
    windowProblems: plan.window.problems,
  };
  if (!o.live) return report;
  if (plan.wouldRevert) {
    throw new SignerError(
      "WOULD_REVERT",
      `the contract would refuse this: ${plan.wouldRevert}. Nothing was sent.`,
    );
  }
  const sent = await (d.sendCall ?? sendEvmCall)(req, plan, liroRoomsAbi);
  return { ...report, txHash: sent.txHash, block: sent.block };
}
