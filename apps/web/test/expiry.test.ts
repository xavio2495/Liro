import { describe, expect, it } from "vitest";
import { buildRoom, type Hex, type RoomEvent } from "../src/model.js";

// Regression: the contract accepts any expiry above now (uint64 max is the usual "never expires"), and an
// out-of-range date used to make buildRoom throw RangeError, so the whole explorer failed to load.
describe("model: grant expiry edge cases", () => {
  const DOC = `0x${"d0".repeat(32)}` as Hex;
  const OWNER = "0xa4E3295b61c1F40F1718d19ce37E86e5cA6D820E" as Hex;
  const H = (n: number) => `0x${n.toString(16).padStart(2, "0").repeat(32)}` as Hex;
  const ev = (expiry: bigint): RoomEvent[] => [
    {
      kind: "DocumentRegistered",
      docId: DOC,
      uploader: OWNER,
      manifestHash: H(1),
      bodyHash: H(2),
      uri: "x",
      memberSetDigest: H(3),
      epoch: 0n,
      blockNumber: 1n,
      logIndex: 0,
      txHash: H(4),
    },
    {
      kind: "GrantIssued",
      docId: DOC,
      recipient: OWNER,
      bodyHash: H(2),
      uri: "x",
      epoch: 0n,
      expiry,
      blockNumber: 2n,
      logIndex: 0,
      txHash: H(5),
    },
  ];
  it("the contract accepts any expiry above now, so uint64 max ('never expires') must render, not crash the room", () => {
    for (const expiry of [(1n << 64n) - 1n, 10n ** 13n, 8_640_000_000_001n]) {
      expect(() => buildRoom(ev(expiry), 1_800_000_000n), `expiry ${expiry}`).not.toThrow();
    }
  });
});
