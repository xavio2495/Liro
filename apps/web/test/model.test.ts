import { describe, expect, it } from "vitest";
import { buildRoom, fmtExpiry, type Hex, type RoomEvent } from "../src/model.js";

const DOC = `0x${"d0".repeat(32)}` as Hex;
const OWNER = "0xa4E3295b61c1F40F1718d19ce37E86e5cA6D820E" as Hex;
const ALICE = "0xF1E70C24817E00aee286f7275e14e61cABD20741" as Hex;
const BOB = "0x1111111111111111111111111111111111111111" as Hex;
const H = (n: number) => `0x${n.toString(16).padStart(2, "0").repeat(32)}` as Hex;
const NOW = 1_800_000_000n;
let seq = 0;
const pos = (block: number) => ({ blockNumber: BigInt(block), logIndex: seq++, txHash: H(seq) });

const registered = (block: number, epoch: bigint): RoomEvent => ({
  kind: "DocumentRegistered",
  docId: DOC,
  uploader: OWNER,
  manifestHash: H(1 + Number(epoch)),
  bodyHash: H(9),
  uri: "file:x",
  memberSetDigest: H(50 + Number(epoch)),
  epoch,
  ...pos(block),
});
const granted = (block: number, who: Hex, epoch: bigint, expiry = 0n): RoomEvent => ({
  kind: "GrantIssued",
  docId: DOC,
  recipient: who,
  bodyHash: H(9),
  uri: "file:x",
  epoch,
  expiry,
  ...pos(block),
});
const revoked = (block: number, who: Hex, epoch: bigint): RoomEvent => ({
  kind: "Revoked",
  docId: DOC,
  recipient: who,
  epoch,
  ...pos(block),
});
const accessed = (block: number, who: Hex, epoch: bigint): RoomEvent => ({
  kind: "Accessed",
  docId: DOC,
  recipient: who,
  bodyHash: H(9),
  epoch,
  ...pos(block),
});

const grantOf = (events: RoomEvent[], who: Hex, now = NOW) =>
  buildRoom(events, now).documents[0]?.grants.find((g) => g.recipient === who);

describe("grant status from the log", () => {
  it("a grant at the current epoch is live", () => {
    const g = grantOf([registered(1, 0n), granted(2, ALICE, 0n)], ALICE);
    expect(g?.status).toBe("live");
    expect(g?.recipientQor).toBe("qor178nscfyp0cq2ac5x7un4u98xrj4ayp6pt0kw08");
  });

  it("a revoke after the grant revokes it; a re-grant after the revoke makes it live again", () => {
    const base = [registered(1, 0n), granted(2, ALICE, 0n), revoked(3, ALICE, 0n)];
    expect(grantOf(base, ALICE)?.status).toBe("revoked");
    expect(grantOf([...base, granted(4, ALICE, 0n)], ALICE)?.status).toBe("live");
  });

  it("a higher-epoch registration supersedes older grants until the owner re-grants", () => {
    const base = [registered(1, 0n), granted(2, ALICE, 0n), granted(2, BOB, 0n), registered(5, 1n)];
    expect(grantOf(base, ALICE)?.status).toBe("superseded");
    expect(grantOf(base, ALICE)?.note).toMatch(/epoch 1/);
    const regranted = [...base, granted(6, ALICE, 1n)];
    expect(grantOf(regranted, ALICE)?.status).toBe("live");
    expect(grantOf(regranted, BOB)?.status).toBe("superseded");
  });

  it("an expired grant is expired, one that has not lapsed yet is live", () => {
    expect(grantOf([registered(1, 0n), granted(2, ALICE, 0n, NOW - 1n)], ALICE)?.status).toBe(
      "expired",
    );
    expect(grantOf([registered(1, 0n), granted(2, ALICE, 0n, NOW + 100n)], ALICE)?.status).toBe(
      "live",
    );
  });

  it("the order of the input does not matter, only block and log index", () => {
    const evs = [registered(1, 0n), granted(2, ALICE, 0n), revoked(3, ALICE, 0n)];
    expect(grantOf([...evs].reverse(), ALICE)?.status).toBe("revoked");
  });
});

describe("documents, epochs and audit trail", () => {
  const events = [
    registered(1, 0n),
    granted(2, ALICE, 0n),
    granted(2, BOB, 0n),
    accessed(3, ALICE, 0n),
    revoked(4, BOB, 0n),
    registered(5, 1n),
    granted(6, ALICE, 1n),
  ];
  const room = buildRoom(events, NOW);

  it("one document, current registration is the highest epoch, history keeps both", () => {
    expect(room.documents).toHaveLength(1);
    expect(room.documents[0]?.current.epoch).toBe(1n);
    expect(room.documents[0]?.history.map((h) => h.epoch)).toEqual([0n, 1n]);
  });

  it("members per epoch come from the grants at that epoch, with the registered digest", () => {
    const eps = room.documents[0]?.epochs ?? [];
    expect(eps.map((e) => e.epoch)).toEqual([0n, 1n]);
    expect(eps[0]?.recipients).toHaveLength(2);
    expect(eps[1]?.recipients).toEqual(["qor178nscfyp0cq2ac5x7un4u98xrj4ayp6pt0kw08"]);
    expect(eps[0]?.memberSetDigest).toBe(H(50));
    expect(eps[1]?.memberSetDigest).toBe(H(51));
  });

  it("the audit log lists every event, newest first, with qor1 actors", () => {
    expect(room.audit).toHaveLength(events.length);
    expect(room.audit[0]?.blockNumber).toBe(6n);
    expect(room.audit.at(-1)?.kind).toBe("DocumentRegistered");
    expect(room.audit.map((r) => r.kind)).toContain("Accessed");
    expect(room.audit.every((r) => r.actor.startsWith("qor1"))).toBe(true);
  });

  it("no events, no documents", () => {
    expect(buildRoom([], NOW)).toEqual({ documents: [], audit: [] });
  });
});

describe("expiry formatting never crashes the room", () => {
  it("0 is no expiry, a normal time is an ISO date, and anything past year 9999 is far future", () => {
    expect(fmtExpiry(0n)).toBe("no expiry");
    expect(fmtExpiry(1_800_000_000n)).toBe("2027-01-15T08:00:00Z");
    expect(fmtExpiry(253_402_300_799n)).toBe("9999-12-31T23:59:59Z");
    for (const e of [253_402_300_800n, 8_640_000_000_001n, 10n ** 13n, 2n ** 64n - 1n]) {
      expect(fmtExpiry(e)).toBe("never (far future)");
    }
  });

  it("a uint64-max 'never expires' grant renders as live with a readable note, in the grant and the audit log", () => {
    const events: RoomEvent[] = [registered(1, 0n), granted(2, ALICE, 0n, 2n ** 64n - 1n)];
    const room = buildRoom(events, NOW);
    const g = room.documents[0]?.grants[0];
    expect(g?.status).toBe("live");
    expect(g?.note).toMatch(/never \(far future\)/);
    expect(room.audit[0]?.detail).toMatch(/never \(far future\)/);
  });

  it("an enormous expiry that is already past 'now' cannot be expired, and one in the past still is", () => {
    expect(grantOf([registered(1, 0n), granted(2, ALICE, 0n, 2n ** 64n - 1n)], ALICE)?.status).toBe(
      "live",
    );
    expect(grantOf([registered(1, 0n), granted(2, ALICE, 0n, NOW - 1n)], ALICE)?.note).toMatch(
      /expired at 20/,
    );
  });
});
