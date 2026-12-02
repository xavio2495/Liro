import { describe, expect, it } from "vitest";
import { digestBody } from "../src/v2/chunkDigest.js";
import { chunkLeaf, merkleRoot } from "../src/v2/chunkTree.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  decodePack,
  encodeHint,
  encodePack,
  type PackSource,
  readPackStreaming,
} from "../src/v2/liropack.js";
import { rnd } from "./support/v2-fixtures.js";

const big = (n: number) => {
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65_536)
    crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65_536)));
  return out;
};
const source = (b: Uint8Array): PackSource & { reads: Array<[number, number]> } => {
  const reads: Array<[number, number]> = [];
  return {
    size: b.length,
    reads,
    read: async (s, e) => {
      reads.push([s, e]);
      return b.slice(s, e);
    },
  };
};
const code = async (f: () => Promise<unknown>) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};

describe("reading a .liro file without loading it", () => {
  const envelope = rnd(900);
  const body = big(2 * (1 << 20) + 5000);
  const full = {
    hint: encodeHint({
      network: "qorechain-diana",
      contract: rnd(20),
      roomId: rnd(32),
      docId: rnd(32),
    }),
    envelope,
    roster: rnd(300),
    body,
    sidecars: rnd(50),
  };
  const bytes = encodePack(full);

  it("returns the same small sections as the whole-file decoder, and the body only as a range", async () => {
    const src = source(bytes);
    const r = await readPackStreaming(src);
    const d = decodePack(bytes);
    expect(Array.from(r.pack.envelope)).toEqual(Array.from(d.envelope));
    expect(Array.from(r.pack.hint ?? [])).toEqual(Array.from(d.hint ?? []));
    expect(Array.from(r.pack.roster ?? [])).toEqual(Array.from(d.roster ?? []));
    expect(Array.from(r.pack.sidecars ?? [])).toEqual(Array.from(d.sidecars ?? []));
    expect("body" in r.pack).toBe(false);
    expect(r.body?.length).toBe(body.length);
    expect(Array.from(bytes.subarray(r.body?.start, (r.body?.start ?? 0) + 8))).toEqual(
      Array.from(body.subarray(0, 8)),
    );
    // the body was never read
    expect(src.reads.every(([s, e]) => e - s < 1000)).toBe(true);
  });

  it("a pack with no body reads fine; the same refusals as the whole-file decoder", async () => {
    const small = encodePack({ envelope });
    expect((await readPackStreaming(source(small))).body).toBeUndefined();
    expect(await code(() => readPackStreaming(source(new Uint8Array(30))))).toBe(
      "UNSUPPORTED_FORMAT",
    );
    const wrongMagic = bytes.slice();
    wrongMagic[0] = 0;
    expect(await code(() => readPackStreaming(source(wrongMagic)))).toBe("UNSUPPORTED_FORMAT");
    const truncated = bytes.subarray(0, bytes.length - 10);
    expect(await code(() => readPackStreaming(source(truncated)))).toBe("MALFORMED");
    expect(await code(() => readPackStreaming(source(new Uint8Array([...bytes, 1]))))).toBe(
      "MALFORMED",
    );
    const noEnvelope = encodePack({ envelope });
    // remove the envelope section by re-writing the count and the type is not worth it: an envelope-less pack is built by hand
    const hand = new Uint8Array([
      ...new TextEncoder().encode("LIROPACK"),
      1,
      0,
      0,
      0,
      1,
      3,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      1,
      7,
    ]);
    expect(await code(() => readPackStreaming(source(hand)))).toBe("MALFORMED");
    void noEnvelope;
  });

  it("a section type out of order, repeated or unknown is refused", async () => {
    const mk = (types: number[]) => {
      const parts: number[] = [...new TextEncoder().encode("LIROPACK"), 1, 0, 0, 0, types.length];
      for (const t of types) parts.push(t, 0, 0, 0, 0, 0, 0, 0, 0);
      return new Uint8Array(parts);
    };
    expect(await code(() => readPackStreaming(source(mk([2, 1]))))).toBe("NON_CANONICAL");
    expect(await code(() => readPackStreaming(source(mk([2, 2]))))).toBe("NON_CANONICAL");
    expect(await code(() => readPackStreaming(source(mk([9]))))).toBe("MALFORMED");
  });
});

describe("the chunk root of a body that is read, not held", () => {
  it("equals the root over the same chunks in memory, and reads one chunk at a time", async () => {
    const wire = (1 << 20) + 16;
    const body = big(2 * wire + 700);
    const chunks = [body.subarray(0, wire), body.subarray(wire, 2 * wire), body.subarray(2 * wire)];
    const want = merkleRoot(chunks.map((c, i) => chunkLeaf(i, c)));
    const reads: number[] = [];
    const d = await digestBody(async (s, e) => (reads.push(e - s), body.slice(s, e)), body.length);
    expect(Array.from(d.root)).toEqual(Array.from(want));
    expect(d).toMatchObject({ chunkCount: 3, sizePadded: body.length });
    expect(Math.max(...reads)).toBe(wire);
  });
  it("refuses a body with nothing in its last chunk, a short read and an empty body", async () => {
    const wire = (1 << 20) + 16;
    const exactPlusTag = big(wire + 16); // the last chunk would hold only a tag
    expect(
      await code(() => digestBody(async (s, e) => exactPlusTag.slice(s, e), exactPlusTag.length)),
    ).toBe("MALFORMED");
    const b = big(wire + 100);
    expect(await code(() => digestBody(async (s, e) => b.slice(s, e - 1), b.length))).toBe(
      "TRUNCATED",
    );
    expect(await code(() => digestBody(async () => new Uint8Array(0), 0))).toBe("MALFORMED");
  });
});
