import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Hex } from "viem";
import { describe, expect, it } from "vitest";
import { LogFold, LogFoldError, TOPIC, unsupportedDynamicEvents } from "../src/logfold.js";

interface FixtureEvent {
  index: number;
  name: string;
  roomId: Hex;
  topics: Hex[];
  data: Hex;
  seq: number;
  headAfter: Hex;
}
const fixture = JSON.parse(
  readFileSync(
    join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "..",
      "packages",
      "abi",
      "test",
      "fixtures",
      "v2-events.json",
    ),
    "utf8",
  ),
) as {
  events: FixtureEvent[];
  finalHeads: { roomId: Hex; seq: number; head: Hex }[];
  emitter: string;
};

describe("logHead recomputation against the contract's own events (dev-4's fixture)", () => {
  it("reproduces headAfter and the sequence number of every one of the real events", () => {
    const fold = new LogFold();
    expect(fixture.events.length).toBeGreaterThan(30);
    for (const e of fixture.events) {
      const r = fold.add({ topics: e.topics, data: e.data });
      expect(r.roomId.toLowerCase(), `room of #${e.index} ${e.name}`).toBe(e.roomId.toLowerCase());
      expect(r.seq, `seq of #${e.index} ${e.name}`).toBe(e.seq);
      expect(r.head, `head after #${e.index} ${e.name}`).toBe(e.headAfter);
    }
  });

  it("ends at the logHeadOf the contract reported for each room", () => {
    const fold = new LogFold();
    for (const e of fixture.events) fold.add({ topics: e.topics, data: e.data });
    for (const f of fixture.finalHeads) {
      expect(fold.matches(f.roomId, { head: f.head, seq: f.seq }), f.roomId).toBe(true);
    }
  });

  it("covers every kind of event, including the three that are folded specially", () => {
    const names = new Set(fixture.events.map((e) => e.name));
    for (const n of [
      "LeavesRevoked",
      "RoleChangeProposed",
      "RoleChangeCancelled",
      "CompromiseProposed",
      "DocumentAnchored",
    ]) {
      expect(names.has(n), n).toBe(true);
    }
    const topics = new Set(fixture.events.map((e) => e.topics[0]));
    for (const t of Object.values(TOPIC)) expect(topics.has(t), t).toBe(true); // the selectors from the ABI are the ones on chain
  });

  it("detects an indexer that drops, repeats, reorders or alters an event", () => {
    const run = (events: FixtureEvent[]) => {
      const f = new LogFold();
      for (const e of events) f.add({ topics: e.topics, data: e.data });
      return f;
    };
    const room = fixture.finalHeads[0] as { roomId: Hex; seq: number; head: Hex };
    const mine = fixture.events.filter((e) => e.roomId.toLowerCase() === room.roomId.toLowerCase());
    const onChain = { head: room.head, seq: room.seq };
    expect(run(fixture.events).matches(room.roomId, onChain)).toBe(true);

    const dropped = fixture.events.filter((e) => e !== mine[5]);
    expect(run(dropped).matches(room.roomId, onChain)).toBe(false);

    const repeated = [...fixture.events];
    repeated.splice(fixture.events.indexOf(mine[3] as FixtureEvent), 0, mine[3] as FixtureEvent);
    expect(run(repeated).matches(room.roomId, onChain)).toBe(false);

    const swapped = [...fixture.events];
    const i = swapped.indexOf(mine[4] as FixtureEvent);
    const j = swapped.indexOf(mine[5] as FixtureEvent);
    [swapped[i], swapped[j]] = [swapped[j] as FixtureEvent, swapped[i] as FixtureEvent];
    expect(run(swapped).matches(room.roomId, onChain)).toBe(false);

    const altered = fixture.events.map((e) =>
      e === mine[2] ? { ...e, data: `${e.data.slice(0, -2)}00` as Hex } : e,
    );
    expect(run(altered).matches(room.roomId, onChain)).toBe(false);
  });

  it("refuses a cancellation for a proposal it never saw, and malformed LeavesRevoked data", () => {
    const f = new LogFold();
    expect(() =>
      f.add({ topics: [TOPIC.roleChangeCancelled, `0x${"9".repeat(64)}`], data: "0x" }),
    ).toThrow(LogFoldError);
    const bad = (data: Hex) =>
      f.add({ topics: [TOPIC.leavesRevoked, `0x${"1".repeat(64)}`, `0x${"2".repeat(64)}`], data });
    expect(() => bad("0x")).toThrow(LogFoldError);
    expect(() => bad(`0x${"0".repeat(63)}1${"0".repeat(63)}5`)).toThrow(LogFoldError);
    expect(() => f.add({ topics: [], data: "0x" })).toThrow(LogFoldError);
  });

  it("reports the zero head before a room's first event", () => {
    expect(new LogFold().headOf(`0x${"3".repeat(64)}`)).toEqual({
      seq: 0,
      head: `0x${"0".repeat(64)}`,
    });
  });
});

describe("the fold refuses what it does not understand", () => {
  it("knows an encoding rule for every event with a dynamic field the contract declares (add one and this fails)", () => {
    expect(unsupportedDynamicEvents()).toEqual([]);
  });

  it("refuses an event the ABI does not declare instead of folding it as static words", () => {
    const f = new LogFold();
    expect(() =>
      f.add({ topics: [`0x${"ab".repeat(32)}`, `0x${"1".repeat(64)}`], data: "0x" }),
    ).toThrow(/does not declare/);
  });
});
