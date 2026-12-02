import { liroRoomsAbi } from "@liro/abi";
import { decodeFunctionData } from "viem";
import { describe, expect, it, vi } from "vitest";
import { SignerError } from "../src/config.js";
import { buildRevoke, revokeLeaves } from "../src/revoke.js";

const h = (b: string) => b.repeat(32);
const NET = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: "",
  rpc: "",
  evmRpc: "",
  profile: "diana",
} as never;
const handle = { evmAddress: "0xA4E3295b61c1F40F1718d19ce37E86e5cA6D820E" } as never;
const code = async (p: Promise<unknown> | (() => unknown)) => {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};
const plan = (o: object = {}) => ({
  gasLimit: 90_000n,
  expectedFeeUqor: 7_000n,
  windowCostUqor: 13_000n,
  wouldRevert: undefined,
  window: { ok: true, problems: [] },
  ...o,
});

describe("revoke-leaves", () => {
  it("builds exactly the contract call, refuses malformed or repeated leaves and oversized lists", () => {
    const b = buildRevoke({ room: h("11"), doc: h("22"), leaves: [h("33"), `0x${h("44")}`] });
    const call = decodeFunctionData({ abi: liroRoomsAbi, data: b.data });
    expect(call.functionName).toBe("revokeLeaves");
    expect(call.args).toEqual([`0x${h("11")}`, `0x${h("22")}`, [`0x${h("33")}`, `0x${h("44")}`]]);
    const bad = (o: object) => () =>
      buildRevoke({ room: h("11"), doc: h("22"), leaves: [h("33")], ...o });
    expect(bad({ room: "11" })).toThrow(SignerError);
    expect(bad({ leaves: [] })).toThrow(/at least one/);
    expect(bad({ leaves: [h("33"), h("33")] })).toThrow(/twice/);
    expect(bad({ leaves: ["00".repeat(32)] })).toThrow(/zero leaf/);
    expect(bad({ leaves: ["zz".repeat(32)] })).toThrow(SignerError);
    expect(
      bad({
        leaves: Array.from({ length: 257 }, (_, i) => i.toString(16).padStart(64, "0")).map(
          (x, i) => (i === 0 ? "01".repeat(32) : x),
        ),
      }),
    ).toThrow(/at most 256/);
  });

  it("a dry run reports and sends nothing; a call the contract would refuse is never sent", async () => {
    const sendCall = vi.fn(async () => ({ txHash: "0xabc", block: "9" }));
    const request = { room: h("11"), doc: h("22"), leaves: [h("33")] };
    const dry = (await revokeLeaves(
      { net: NET, handle, request, live: false, env: {} },
      { planCall: (async () => plan()) as never, sendCall: sendCall as never },
    )) as Record<string, unknown>;
    expect(dry).toMatchObject({
      dryRun: true,
      step: "revoke-leaves",
      gasLimit: "90000",
      wouldRevert: null,
    });
    expect(String(dry.meaning)).toMatch(/already downloaded stays readable/);
    expect(sendCall).not.toHaveBeenCalled();
    expect(
      await code(
        revokeLeaves(
          { net: NET, handle, request, live: true, env: {} },
          {
            planCall: (async () => plan({ wouldRevert: "NotAuthorized" })) as never,
            sendCall: sendCall as never,
          },
        ),
      ),
    ).toBe("WOULD_REVERT");
    expect(sendCall).not.toHaveBeenCalled();
    const live = (await revokeLeaves(
      { net: NET, handle, request, live: true, env: {} },
      { planCall: (async () => plan()) as never, sendCall: sendCall as never },
    )) as Record<string, unknown>;
    expect(live).toMatchObject({ status: "removed (recorded on QoreChain)", txHash: "0xabc" });
    expect(sendCall).toHaveBeenCalledTimes(1);
  });

  it("no LiroRooms known on the network is refused", async () => {
    const other = { ...(NET as object), profile: "vladi" } as never;
    expect(
      await code(
        revokeLeaves(
          {
            net: other,
            handle,
            request: { room: h("11"), doc: h("22"), leaves: [h("33")] },
            live: false,
            env: {},
          },
          { planCall: (async () => plan()) as never },
        ),
      ),
    ).toBe("NOT_CONFIGURED");
  });
});
