import { describe, expect, it } from "vitest";
import { openBody, sealBody } from "../src/v2/body.js";
import { decodeBundle, encodeBundle, planBundle, sha3OfStream } from "../src/v2/bundle.js";
import { concat, toHex } from "../src/v2/bytes.js";
import { isV2Error } from "../src/v2/errors.js";
import { sealBodyStreaming } from "../src/v2/streamSeal.js";
import { rnd } from "./support/v2-fixtures.js";

const dek = rnd(32);
const ctx = rnd(32);
const salt = rnd(16);

const files = (sizes: number[]) =>
  sizes.map((n, i) => ({
    name: `f${i}.bin`,
    mime: "application/octet-stream",
    mtime: BigInt(i),
    data: Uint8Array.from({ length: n }, (_, k) => (k * 13 + i) & 0xff),
  }));

/** Pieces of odd sizes, to prove the chunker does not depend on how the files are read. */
async function* pieces(fs: Array<{ data: Uint8Array }>, step: number) {
  for (const f of fs)
    for (let o = 0; o < f.data.length; o += step) yield f.data.subarray(o, o + step);
}

describe("streaming seal equals sealing the whole plaintext", () => {
  for (const [name, sizes] of [
    ["one small file", [10]],
    ["several files, one chunk", [100, 200, 5]],
    ["spans chunks", [700, 900, 33]],
    ["exact chunk boundary", [256 - 40]],
    ["empty file among others", [0, 300]],
  ] as const) {
    it(name, async () => {
      const fs = files([...sizes]);
      const whole = encodeBundle({ title: "T", message: "M", files: fs });
      const reference = await sealBody({
        dek,
        bodyCtx: ctx,
        salt16: salt,
        plaintext: whole.plaintext,
        chunkSize: 256,
      });
      const infos = await Promise.all(
        fs.map(async (f) => ({
          name: f.name,
          mime: f.mime,
          mtime: f.mtime,
          size: BigInt(f.data.length),
          sha3: await sha3OfStream(pieces([f], 7)),
        })),
      );
      const plan = planBundle({ title: "T", message: "M", files: infos });
      expect(plan.paddedLength).toBe(whole.plaintext.length);
      const got: Uint8Array[] = [];
      const r = await sealBodyStreaming({
        dek,
        bodyCtx: ctx,
        salt16: salt,
        prefix: plan.prefix,
        files: pieces(fs, 61),
        paddedLength: plan.paddedLength,
        dataLength: sizes.reduce((a, b) => a + b, 0),
        chunkSize: 256,
        onChunk: (c) => void got.push(c),
      });
      expect(got.map(toHex)).toEqual(reference.chunks.map(toHex));
      expect(toHex(r.root)).toBe(toHex(reference.root));
      expect(toHex(r.indexHash)).toBe(toHex(reference.indexHash));
      expect(toHex(r.bodyCommit)).toBe(toHex(reference.bodyCommit));
      // and the chunks open back into the same files
      const opened = await openBody({
        dek,
        bodyCtx: ctx,
        salt16: salt,
        bodyCommit: r.bodyCommit,
        chunks: got,
        chunkCount: r.chunkCount,
        expectedRoot: r.root,
        chunkSize: 256,
      });
      const back = decodeBundle(concat(...opened));
      expect(back.files.map((f) => f.data.length)).toEqual(sizes);
    });
  }

  it("holds only a couple of chunks at a time: the sink sees chunks in order and the leaves are all that is kept", async () => {
    const fs = files([5000]);
    const infos = [
      {
        name: "f0.bin",
        mime: "x",
        mtime: 0n,
        size: 5000n,
        sha3: await sha3OfStream(pieces(fs, 100)),
      },
    ];
    const plan = planBundle({ title: "", message: "", files: infos });
    const order: number[] = [];
    const r = await sealBodyStreaming({
      dek,
      bodyCtx: ctx,
      salt16: salt,
      prefix: plan.prefix,
      files: pieces(fs, 1000),
      paddedLength: plan.paddedLength,
      dataLength: 5000,
      chunkSize: 512,
      onChunk: (_c, i) => void order.push(i),
    });
    expect(order).toEqual(Array.from({ length: r.chunkCount }, (_, i) => i));
    expect(r.leaves.length).toBe(r.chunkCount);
  });

  it("refuses files longer or shorter than the plan, and stops when the sink throws", async () => {
    const fs = files([300]);
    const infos = [
      {
        name: "f0.bin",
        mime: "x",
        mtime: 0n,
        size: 300n,
        sha3: await sha3OfStream(pieces(fs, 100)),
      },
    ];
    const plan = planBundle({ title: "", message: "", files: infos });
    const base = {
      dek,
      bodyCtx: ctx,
      salt16: salt,
      prefix: plan.prefix,
      paddedLength: plan.paddedLength,
      dataLength: 300,
      chunkSize: 256,
      onChunk: () => {},
    };
    const code = async (f: () => Promise<unknown>) => {
      try {
        await f();
        return "no error";
      } catch (e) {
        return isV2Error(e) ? e.code : String((e as Error).message);
      }
    };
    expect(await code(() => sealBodyStreaming({ ...base, files: pieces(files([301]), 50) }))).toBe(
      "MALFORMED",
    );
    expect(await code(() => sealBodyStreaming({ ...base, files: pieces(files([299]), 50) }))).toBe(
      "MALFORMED",
    );
    expect(
      await code(() =>
        sealBodyStreaming({
          ...base,
          onChunk: () => {
            throw new Error("disk full");
          },
          files: pieces(fs, 50),
        }),
      ),
    ).toBe("disk full");
  });
});
