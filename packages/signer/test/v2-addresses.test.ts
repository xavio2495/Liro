import { describe, expect, it } from "vitest";
import { chainContextFrom } from "../src/bridge/chain-context.js";
import { v2Addresses } from "../src/v2-addresses.js";

const ROOMS = "0xad586c2d03d6e077483e208228511a9c1e0a2c7c";
const KS = "0x1cd2ff669be522e7594c3bae6a1ea89764bd2500";

describe("where the V2 contracts are", () => {
  it("on diana they come from the profile's pinned deployment, with no setup", () => {
    expect(v2Addresses({ profile: "diana" }, {})).toEqual({ rooms: ROOMS, keyStatus: KS });
  });

  it("an environment variable overrides the profile, each on its own", () => {
    const other = `0x${"ab".repeat(20)}`;
    expect(v2Addresses({ profile: "diana" }, { LIRO_ROOMS_ADDRESS: other })).toEqual({
      rooms: other,
      keyStatus: KS,
    });
    expect(v2Addresses({ profile: "diana" }, { LIRO_KEY_STATUS_ADDRESS: `  ${other} ` })).toEqual({
      rooms: ROOMS,
      keyStatus: other,
    });
  });

  it("mainnet has no V2 deployment and nothing is guessed for it", () => {
    expect(v2Addresses({ profile: "vladi" }, {})).toEqual({});
  });

  it("the bridge has a chain context on diana by default, and none on mainnet without an address", () => {
    const net = (profile: string) =>
      ({ profile, evmChainId: 9800, evmRpc: "http://127.0.0.1:1", rest: "" }) as never;
    expect(chainContextFrom(net("diana"), {})).toBeTypeOf("function");
    expect(chainContextFrom(net("vladi"), {})).toBeUndefined();
    expect(() => chainContextFrom(net("diana"), { LIRO_ROOMS_ADDRESS: "0x1234" })).toThrow(
      /not a valid 0x address/,
    );
  });
});
