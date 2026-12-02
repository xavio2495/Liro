import { describe, expect, it, vi } from "vitest";
import { SignerError } from "../src/config.js";
import {
  buildCreateRoom,
  createRoom,
  roomIdOf,
  roomSalt,
  toEvmAddress,
} from "../src/room-create.js";

const ROOMS = "0xad586c2d03d6e077483e208228511a9c1e0a2c7c";
const DEPLOYER = "0xacf7cf8d774dd0287c76a944a669c44f89321d7f";
const OWNER = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
const NET = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: "",
  rpc: "",
  evmRpc: "",
  profile: "diana",
} as never;
const code = async (p: Promise<unknown> | (() => unknown)) => {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};
const base = {
  label: "liro-demo-room-1",
  admin: OWNER,
  delaySeconds: 0n,
  flags: 0,
  uploaders: [DEPLOYER],
  grantors: [OWNER],
  guardians: [OWNER],
  relayers: [] as string[],
};

describe("room ids and addresses", () => {
  it("the room id is the contract's own formula: the same label from the same account is the same room", () => {
    const a = buildCreateRoom(base, ROOMS, 9800, DEPLOYER);
    // the id the plan quoted to product-head before anything was sent
    expect(a.roomId).toBe("0xa668280a5700cc958d8a146ae8747c4682ce53ad90c2fe8ff7d81f74bb17f062");
    expect(buildCreateRoom(base, ROOMS, 9800, DEPLOYER).roomId).toBe(a.roomId);
    expect(buildCreateRoom({ ...base, label: "other" }, ROOMS, 9800, DEPLOYER).roomId).not.toBe(
      a.roomId,
    );
    expect(
      buildCreateRoom(base, ROOMS, 9800, "0xa4e3295b61c1f40f1718d19ce37e86e5ca6d820e").roomId,
    ).not.toBe(a.roomId);
    expect(roomIdOf(9800, ROOMS, DEPLOYER, roomSalt("liro-demo-room-1"))).toBe(a.roomId);
  });

  it("accepts qor1 and 0x forms, refuses a bad checksum and anything else", () => {
    expect(toEvmAddress(OWNER)).toBe("0xa4e3295b61c1f40f1718d19ce37e86e5ca6d820e");
    expect(toEvmAddress("0xa4E3295b61c1F40F1718d19ce37E86e5cA6D820E")).toBe(
      "0xa4e3295b61c1f40f1718d19ce37e86e5ca6d820e",
    );
    expect(() => toEvmAddress("0xa4E3295b61c1F40F1718d19ce37E86e5cA6D820e")).toThrow(SignerError); // wrong checksum
    for (const bad of ["", "0x12", "qor1short", "hello"])
      expect(() => toEvmAddress(bad)).toThrow(SignerError);
  });

  it("refuses what the contract would: too long a delay, unknown flags, a drop room with an uploader, 17 holders, a bad label", () => {
    const b = (o: object) => () => buildCreateRoom({ ...base, ...o }, ROOMS, 9800, DEPLOYER);
    expect(b({ delaySeconds: 31n * 86_400n })).toThrow(/30 days/);
    expect(b({ flags: 128 })).toThrow(/user flags/);
    expect(b({ flags: 1 << 14 })).toThrow(/user flags/);
    expect(b({ flags: 32 })).toThrow(/drop room/); // ANON_DROP with the uploader in the base request
    expect(() =>
      buildCreateRoom({ ...base, flags: 32, uploaders: [] }, ROOMS, 9800, DEPLOYER),
    ).not.toThrow();
    expect(
      b({
        guardians: Array.from(
          { length: 17 },
          (_, i) => `0x${(i + 1).toString(16).padStart(40, "0")}`,
        ),
      }),
    ).toThrow(/at most 16/);
    for (const label of ["", "x".repeat(65), "bad\nlabel"])
      expect(() => roomSalt(label)).toThrow(SignerError);
  });
});

describe("create-room", () => {
  const handle = { evmAddress: "0xACF7Cf8d774Dd0287C76a944a669c44F89321d7F" } as never;
  const plan = (over: object = {}) => ({
    gasLimit: 167_168n,
    expectedFeeUqor: 12_860n,
    windowCostUqor: 25_076n,
    wouldRevert: undefined,
    window: { ok: false, problems: ["no live window"] },
    ...over,
  });

  it("a dry run reports the room id, the roles, the gas and the fee, and sends nothing", async () => {
    const sendCall = vi.fn();
    const r = (await createRoom(
      { net: NET, handle, request: base, live: false, env: {} },
      {
        planCall: (async () => plan()) as never,
        sendCall: sendCall as never,
        roomExists: async () => false,
      },
    )) as Record<string, unknown>;
    expect(r).toMatchObject({
      dryRun: true,
      contract: ROOMS,
      sender: DEPLOYER,
      roomId: "0xa668280a5700cc958d8a146ae8747c4682ce53ad90c2fe8ff7d81f74bb17f062",
      gasLimit: "167168",
      expectedFeeUqor: "12860",
      windowOk: false,
    });
    expect(r.admin).toBe("0xa4e3295b61c1f40f1718d19ce37e86e5ca6d820e");
    expect(sendCall).not.toHaveBeenCalled();
  });

  it("refuses an existing room, a call the contract would refuse, and a network with no LiroRooms", async () => {
    const send = vi.fn(async () => ({ txHash: "0xabc", block: "1" }));
    const deps = (o: object = {}) => ({
      planCall: (async () => plan(o)) as never,
      sendCall: send as never,
      roomExists: async () => false,
    });
    expect(
      await code(
        createRoom(
          { net: NET, handle, request: base, live: false, env: {} },
          { ...deps(), roomExists: async () => true },
        ),
      ),
    ).toBe("ROOM_EXISTS");
    expect(
      await code(
        createRoom(
          { net: NET, handle, request: base, live: true, env: {} },
          deps({ wouldRevert: "RoomExists" }),
        ),
      ),
    ).toBe("WOULD_REVERT");
    expect(send).not.toHaveBeenCalled();
    expect(
      await code(
        createRoom(
          {
            net: { ...(NET as object), profile: "vladi" } as never,
            handle,
            request: base,
            live: false,
            env: {},
          },
          deps(),
        ),
      ),
    ).toBe("NOT_CONFIGURED");
    const ok = (await createRoom(
      { net: NET, handle, request: base, live: true, env: {} },
      deps({ window: { ok: true, problems: [] } }),
    )) as Record<string, unknown>;
    expect(ok).toMatchObject({ dryRun: false, txHash: "0xabc" });
    expect(send).toHaveBeenCalledTimes(1);
  });
});
