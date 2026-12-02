import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { bytesToHex, rooms, type SlotReader, tableSlotReader } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));

interface Layout {
  keyStatus: {
    contract: string;
    slots: Record<string, string>;
    expect: { account: string; cardsNotBefore: number }[];
  };
  contract: string;
  slots: Record<string, string>;
  expect: {
    getRoom: {
      roomId: string;
      admin: string;
      delay: number;
      flags: number;
      docCount: number;
      logSeq: number;
      migratedTo: string;
      migratedRoomId: string;
    }[];
    getDocument: ({ roomId: string; docId: string } & rooms.DocumentInfo)[];
    anchorAt: ({ roomId: string; docId: string; epoch: number } & rooms.AnchorInfo)[];
    roleInterval: ({ roomId: string; account: string } & rooms.RoleInterval)[];
    isRevoked: { roomId: string; docId: string; leaf: string; revokedAt: number }[];
    docIds: { roomId: string; index: number; docId: string }[];
    logHead: { roomId: string; head: string; seq: number }[];
  };
}

const layout: Layout = JSON.parse(
  readFileSync(join(here, "fixtures", "rooms-layout.json"), "utf8"),
);
const lower = (s: string): string => s.toLowerCase();

/** A slot reader over the recorded words that remembers which slots were asked for. */
function recording(): { read: SlotReader; asked: Set<string> } {
  const inner = tableSlotReader(layout.slots);
  const asked = new Set<string>();
  return {
    asked,
    read: (slot) => {
      asked.add(bytesToHex(slot));
      return inner(slot);
    },
  };
}

describe("the documented storage layout reads what the compiled contract's views return", () => {
  const { read } = recording();

  it("has the recorded history", () => {
    expect(Object.keys(layout.slots).length).toBeGreaterThan(30);
    expect(layout.expect.getRoom.length).toBe(3);
  });

  it("getRoom: admin, delay, flags, counts, migration target, and null for an unknown room", async () => {
    for (const e of layout.expect.getRoom) {
      const got = await rooms.getRoom(read, e.roomId);
      if (e.admin === "0x0000000000000000000000000000000000000000") {
        expect(got).toBeNull();
        continue;
      }
      expect(got).toEqual({
        admin: lower(e.admin),
        delay: e.delay,
        flags: e.flags,
        docCount: e.docCount,
        logSeq: e.logSeq,
        migratedTo: lower(e.migratedTo),
        migratedRoomId: e.migratedRoomId,
      });
    }
  });

  it("getDocument: current epoch, manifest, status, and the time of the first registration", async () => {
    expect(layout.expect.getDocument.length).toBeGreaterThanOrEqual(5);
    for (const { roomId, docId, ...e } of layout.expect.getDocument) {
      expect(await rooms.getDocument(read, roomId, docId)).toEqual(e);
    }
  });

  it("anchorAt: every epoch, the current one, the past ones and a future one", async () => {
    expect(layout.expect.anchorAt.length).toBeGreaterThan(8);
    for (const { roomId, docId, epoch, ...e } of layout.expect.anchorAt) {
      expect(await rooms.anchorAt(read, roomId, docId, epoch)).toEqual(e);
    }
  });

  it("roleIntervalOf: role bits, UPLOADER interval, compromise date, regranted", async () => {
    for (const { roomId, account, ...e } of layout.expect.roleInterval) {
      expect(await rooms.roleInterval(read, roomId, account)).toEqual(e);
    }
    const second = layout.expect.roleInterval.find((r) => r.regranted);
    expect(second).toBeDefined();
  });

  it("isRevoked, docsPage and logHeadOf", async () => {
    for (const e of layout.expect.isRevoked) {
      expect(await rooms.revokedAt(read, e.roomId, e.docId, e.leaf)).toBe(e.revokedAt);
    }
    expect(layout.expect.isRevoked.some((r) => r.revokedAt > 0)).toBe(true);
    for (const e of layout.expect.docIds) {
      if (e.docId !== `0x${"00".repeat(32)}`)
        expect(await rooms.docIdAt(read, e.roomId, e.index)).toBe(e.docId);
    }
    for (const e of layout.expect.logHead) {
      expect(await rooms.logHeadOf(read, e.roomId)).toEqual({ head: e.head, seq: e.seq });
    }
  });

  it("every slot the package asked for is one the contract itself touched", async () => {
    // a slot that is wrong and merely happens to be empty would read as zero; being in the contract's own access list
    // is the proof that the derivation hits the same place as the compiler's. This test makes its own reads, so it
    // does not depend on any other test having run first.
    const own = recording();
    const e = layout.expect;
    for (const r of e.getRoom) await rooms.getRoom(own.read, r.roomId);
    for (const d of e.getDocument) await rooms.getDocument(own.read, d.roomId, d.docId);
    for (const a of e.anchorAt) await rooms.anchorAt(own.read, a.roomId, a.docId, a.epoch);
    for (const r of e.roleInterval) await rooms.roleInterval(own.read, r.roomId, r.account);
    for (const v of e.isRevoked) await rooms.revokedAt(own.read, v.roomId, v.docId, v.leaf);
    for (const i of e.docIds) await rooms.docIdAt(own.read, i.roomId, i.index);
    for (const h of e.logHead) await rooms.logHeadOf(own.read, h.roomId);
    const touched = new Set(Object.keys(layout.slots).map((k) => k.replace(/^0x/, "")));
    const stray = [...own.asked].filter((x) => !touched.has(x));
    expect(stray).toEqual([]);
    expect(own.asked.size).toBeGreaterThan(30);
  });
});

describe("LiroKeyStatus: the watermark slot of an account", () => {
  it("reads cardsNotBefore as the compiled contract returns it, zero for an account that never raised it", async () => {
    const ks = layout.keyStatus;
    expect(ks.expect.length).toBe(3);
    const asked = new Set<string>();
    const table = tableSlotReader(ks.slots);
    const read: SlotReader = (slot) => {
      asked.add(bytesToHex(slot));
      return table(slot);
    };
    for (const e of ks.expect)
      expect(await rooms.cardsNotBefore(read, e.account)).toBe(e.cardsNotBefore);
    expect(ks.expect.some((e) => e.cardsNotBefore === 0)).toBe(true);
    expect(ks.expect.some((e) => e.cardsNotBefore > 0)).toBe(true);
    // every slot asked for is one the contract touched itself
    const touched = new Set(Object.keys(ks.slots).map((k) => k.replace(/^0x/, "")));
    expect([...asked].filter((s) => !touched.has(s))).toEqual([]);
  });
});
