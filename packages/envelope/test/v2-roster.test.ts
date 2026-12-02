import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { fromHex, toHex } from "../src/v2/crypto.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  decodeRoster,
  encodeRoster,
  openRoster,
  type RosterRecord,
  rosterRoot,
  sealRoster,
} from "../src/v2/roster.js";

interface C {
  id: string;
  inputs: { records: Array<{ leaf: string; salt: string; expiresAt: number; card: string }> };
  expected: { plain: string; root: string; leaves: string[] };
}
const cases = (
  JSON.parse(readFileSync(join(import.meta.dirname, "vectors", "v2", "roster.json"), "utf8")) as {
    cases: C[];
  }
).cases;
const recs = (c: C): RosterRecord[] =>
  c.inputs.records.map((r) => ({
    leafHash: fromHex(r.leaf),
    salt: fromHex(r.salt),
    expiresAt: BigInt(r.expiresAt),
    cardBytes: fromHex(r.card),
  }));
const code = async (f: () => unknown) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};

describe("roster.json (the independent vectors)", () => {
  for (const c of cases) {
    it(c.id, () => {
      const r = recs(c);
      expect(toHex(encodeRoster(r))).toBe(c.expected.plain);
      expect(toHex(rosterRoot(r))).toBe(c.expected.root);
      expect(decodeRoster(encodeRoster(r)).map((x) => toHex(x.leafHash))).toEqual(
        r.map((x) => toHex(x.leafHash)),
      );
    });
  }
});

describe("the sealed roster", () => {
  const rk = new Uint8Array(32).fill(4);
  const ctx = new Uint8Array(32).fill(5);
  const records = recs(cases[2] as C);

  it("round trips under RK, and the DEK-style wrong key, a wrong context or a wrong record root all fail", async () => {
    const sealed = await sealRoster(records, rk, ctx, 64);
    const open = (over: Partial<Parameters<typeof openRoster>[0]> = {}) =>
      openRoster({
        chunks: sealed.chunks,
        rk,
        bodyCtx: ctx,
        chunkCount: sealed.chunks.length,
        chunkRoot: sealed.root,
        expectedRosterRoot: sealed.rosterRoot,
        chunkSize: 64,
        ...over,
      });
    expect((await open()).length).toBe(records.length);
    expect(await code(() => open({ rk: new Uint8Array(32).fill(9) }))).toBe("CHUNK_AUTH_FAILED");
    expect(await code(() => open({ bodyCtx: new Uint8Array(32).fill(9) }))).toBe(
      "CHUNK_AUTH_FAILED",
    );
    expect(await code(() => open({ expectedRosterRoot: new Uint8Array(32) }))).toBe(
      "CHUNK_ROOT_MISMATCH",
    );
    expect(await code(() => open({ chunkRoot: new Uint8Array(32) }))).toBe("CHUNK_ROOT_MISMATCH");
  });

  it("refuses unsorted or repeated records, an empty roster for the tree, and a wrong tag", () => {
    const [a, b] = records as [RosterRecord, RosterRecord, RosterRecord];
    expect(() => encodeRoster([b, a])).toThrow(/sorted/);
    expect(() => encodeRoster([a, a])).toThrow(/sorted/);
    expect(() => rosterRoot([])).toThrow(/at least one/);
    expect(() => decodeRoster(new Uint8Array(10))).toThrow();
  });
});
