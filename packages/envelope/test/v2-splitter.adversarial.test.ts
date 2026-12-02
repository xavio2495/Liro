import { sha3_256 } from "@noble/hashes/sha3.js";
import { describe, expect, it } from "vitest";
import { planBundle } from "../src/v2/bundle.js";
import { type BodySink, bundleSplitter } from "../src/v2/document.js";
import { isV2Error } from "../src/v2/errors.js";
import { padme } from "../src/v2/padding.js";
import { rnd } from "./support/v2-fixtures.js";

// The streaming open feeds decrypted plaintext chunk by chunk into a sink BEFORE the Merkle root verifies. The splitter must
// hold the bundle rules at every chunk edge and fail on the first violation; whatever the sink received is provisional.
const enc = (s: string) => new TextEncoder().encode(s);
const code = async (f: () => Promise<unknown> | unknown) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : `untyped: ${String(e)}`;
  }
};
type F = { name: string; data: Uint8Array };
function plain(files: F[], o: { wrongHash?: number; pad?: number } = {}) {
  const prefix = planBundle({
    title: "t",
    message: "m",
    files: files.map((f, i) => ({
      name: f.name,
      mime: "x/y",
      mtime: 1n,
      size: BigInt(f.data.length),
      sha3: o.wrongHash === i ? rnd(32) : sha3_256(f.data),
    })),
  }).prefix;
  const used = prefix.length + files.reduce((a, f) => a + f.data.length, 0);
  const total = o.pad !== undefined ? o.pad : padme(used);
  const out = new Uint8Array(total);
  out.set(prefix);
  let at = prefix.length;
  for (const f of files) {
    out.set(f.data, at);
    at += f.data.length;
  }
  return { bytes: out, prefixLength: prefix.length, used };
}
function recorder() {
  const log: string[] = [];
  const sink: BodySink = {
    onHeader: (h) => void log.push(`header:${h.files.length}`),
    onData: (i, p) => void log.push(`data:${i}:${p.length}`),
  };
  return { log, sink };
}
/** push `bytes` in pieces of `step` bytes, then finish */
async function run(bytes: Uint8Array, step: number, sink: BodySink) {
  const s = bundleSplitter(sink);
  for (let o = 0; o < bytes.length; o += step)
    await s.push(bytes.subarray(o, Math.min(bytes.length, o + step)));
  return s.finish();
}

const a = { name: "a.bin", data: rnd(100) };
const b = { name: "b.bin", data: rnd(37) };
const empty = { name: "e.bin", data: new Uint8Array(0) };

describe("bundleSplitter at chunk edges", () => {
  it.each([1, 7, 64, 100, 137, 1000])(
    "a well-formed bundle splits identically with pieces of %i bytes",
    async (step) => {
      const p = plain([a, b, empty]);
      const { sink, log } = recorder();
      const h = await run(p.bytes, step, sink);
      expect(h.files.length).toBe(3);
      const got = new Map<number, number>();
      for (const l of log) {
        const m = /^data:(\d+):(\d+)$/.exec(l);
        if (m) got.set(Number(m[1]), (got.get(Number(m[1])) ?? 0) + Number(m[2]));
      }
      expect(got.get(0)).toBe(100);
      expect(got.get(1)).toBe(37);
      expect(got.has(2)).toBe(false);
    },
  );

  it.each([1, 64, 100, 137])(
    "a wrong file hash is caught at that file's boundary even when the file ends exactly at a piece edge (step %i)",
    async (step) => {
      const p = plain([a, b], { wrongHash: 0 });
      const { sink, log } = recorder();
      expect(await code(() => run(p.bytes, step, sink))).toBe("CHUNK_AUTH_FAILED");
      // nothing of file b reached the sink after file a failed
      expect(log.some((l) => l.startsWith("data:1:"))).toBe(false);
    },
  );

  it("the last file's wrong hash is caught without waiting for more input when it ends exactly at the end of a piece", async () => {
    const p = plain([a, b], { wrongHash: 1 });
    const s = bundleSplitter(recorder().sink);
    // push everything up to and including b's last byte, but not the padding
    const upto = p.prefixLength + a.data.length + b.data.length;
    expect(await code(() => s.push(p.bytes.subarray(0, upto)))).toBe("CHUNK_AUTH_FAILED");
  });

  it("padding that is not zero is refused when the non-zero byte is the last padding byte, whatever the piece size", async () => {
    // a file size that leaves several bytes of padding
    const big = { name: "a.bin", data: rnd(1000) };
    const p = plain([big]);
    const edge = p.prefixLength + big.data.length;
    expect(p.bytes.length - edge).toBeGreaterThanOrEqual(3);
    p.bytes[p.bytes.length - 1] = 7;
    for (const step of [edge, edge + 1, 64, 1]) {
      expect(await code(() => run(p.bytes, step, recorder().sink)), `step ${step}`).toBe(
        "PADDING_NOT_ZERO",
      );
    }
  });

  it("a body that is longer or shorter than its size class is refused", async () => {
    const used = plain([a]).used;
    expect(
      await code(() => run(plain([a], { pad: padme(used) + 1 }).bytes, 64, recorder().sink)),
    ).toBe("MALFORMED");
    expect(
      await code(() =>
        run(plain([a], { pad: used }).bytes.subarray(0, used - 1), 64, recorder().sink),
      ),
    ).toBe("MALFORMED");
  });

  it("a header longer than the cap, or one that promises more bytes than the body holds, is refused without buffering them", async () => {
    const huge = new Uint8Array(8);
    new DataView(huge.buffer).setUint32(0, 0x7fff_ffff);
    expect(await code(() => bundleSplitter(recorder().sink).push(huge))).toBe("MALFORMED");
    const p = plain([a]);
    const cut = p.bytes.subarray(0, p.prefixLength + 50); // the file is cut off
    expect(await code(() => run(cut, 16, recorder().sink))).toBe("MALFORMED");
  });

  it("a sink that throws stops the split with that error, not a swallowed one", async () => {
    const p = plain([a]);
    const sink: BodySink = {
      onHeader: () => undefined,
      onData: () => {
        throw new Error("disk full");
      },
    };
    expect(await code(() => run(p.bytes, 64, sink))).toBe("untyped: Error: disk full");
  });

  it("the sink may see a file's bytes before the hash fails (provisional by contract), but never a byte of another file after the failure", async () => {
    const p = plain([a, b], { wrongHash: 0 });
    const { sink, log } = recorder();
    await code(() => run(p.bytes, 30, sink));
    expect(log.filter((l) => l.startsWith("data:0:")).length).toBeGreaterThan(0);
    expect(log.some((l) => l.startsWith("data:1:"))).toBe(false);
  });
});
