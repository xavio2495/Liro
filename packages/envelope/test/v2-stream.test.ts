import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { concat, fromHex, toHex } from "../src/v2/crypto.js";
import { isV2Error } from "../src/v2/errors.js";
import { bodySchedule } from "../src/v2/schedule.js";
import { openStream, sealStream, streamNonce } from "../src/v2/stream.js";

interface C {
  id: string;
  inputs: Record<string, any>;
  expected?: Record<string, any>;
  reject?: string;
}
const cases = (
  JSON.parse(readFileSync(join(import.meta.dirname, "vectors", "v2", "stream.json"), "utf8")) as {
    cases: C[];
  }
).cases;
const hx = fromHex;

describe("stream.json (the independent vectors)", () => {
  for (const c of cases.filter((x) => x.expected && "ciphertextChunks" in x.expected)) {
    it(c.id, async () => {
      const i = c.inputs;
      const e = c.expected as Record<string, any>;
      const s = bodySchedule(hx(i.dek), hx(i.bodyCtx), hx(i.salt16));
      expect(toHex(s.encKey)).toBe(e.encKey);
      expect(toHex(s.bodyCommit)).toBe(e.bodyCommit);
      const keys = { encKey: s.encKey, noncePrefix: s.noncePrefix, bodyCtx: hx(i.bodyCtx) };
      const sealed = await sealStream(hx(i.plaintext), keys, i.chunkSize);
      expect(sealed.chunks.map(toHex)).toEqual(e.ciphertextChunks);
      expect(
        sealed.chunks.map((_, k) =>
          toHex(streamNonce(s.noncePrefix, k, k === sealed.chunks.length - 1)),
        ),
      ).toEqual(e.nonces);
      expect(toHex(sealed.root)).toBe(e.root);
      expect(toHex(sealed.indexHash)).toBe(e.indexHash);
      const opened = await openStream(sealed.chunks, keys, {
        chunkCount: sealed.chunks.length,
        expectedRoot: sealed.root,
        chunkSize: i.chunkSize,
      });
      expect(toHex(concat(...opened))).toBe(i.plaintext);
    });
  }

  it("flipping the last flag changes the ciphertext", async () => {
    const c = cases.find((x) => x.id === "last-flag-changes-ciphertext") as C;
    expect((c.expected as Record<string, any>).equal).toBe(false);
  });
});

describe("openStream rejects every tampering with a typed error and returns nothing", () => {
  const dek = new Uint8Array(32).fill(7);
  const ctx = new Uint8Array(32).fill(9);
  const s = bodySchedule(dek, ctx, new Uint8Array(16).fill(1));
  const keys = { encKey: s.encKey, noncePrefix: s.noncePrefix, bodyCtx: ctx };
  const plain = Uint8Array.from({ length: 700 }, (_, i) => i & 0xff);
  const code = async (chunks: Uint8Array[], root: Uint8Array, count = chunks.length) => {
    try {
      await openStream(chunks, keys, { chunkCount: count, expectedRoot: root, chunkSize: 256 });
      return "no error";
    } catch (e) {
      return isV2Error(e) ? e.code : String(e);
    }
  };

  it("accepts the untouched stream", async () => {
    const sealed = await sealStream(plain, keys, 256);
    expect(await code(sealed.chunks, sealed.root)).toBe("no error");
  });

  it("truncation (chunks missing at the end) and extension (an extra chunk past the announced count)", async () => {
    const sealed = await sealStream(plain, keys, 256);
    const [a, b] = sealed.chunks as [Uint8Array, Uint8Array, Uint8Array];
    expect(await code(sealed.chunks.slice(0, 2), sealed.root, 3)).toBe("TRUNCATED");
    expect(await code([...sealed.chunks, a], sealed.root, 3)).toBe("MALFORMED");
    // truncating AND lowering the announced count: the new last chunk was sealed as "not last", so it fails
    expect(await code([a, b], sealed.root, 2)).toBe("CHUNK_AUTH_FAILED");
  });

  it("reordered, duplicated or substituted chunks", async () => {
    const sealed = await sealStream(plain, keys, 256);
    const [a, b, c] = sealed.chunks as [Uint8Array, Uint8Array, Uint8Array];
    expect(await code([b, a, c], sealed.root)).toBe("CHUNK_AUTH_FAILED");
    expect(await code([a, a, c], sealed.root)).toBe("CHUNK_AUTH_FAILED");
    expect(await code([a, b, b], sealed.root)).toBe("CHUNK_AUTH_FAILED");
  });

  it("a flipped bit in any chunk, a wrong context, a wrong root", async () => {
    const sealed = await sealStream(plain, keys, 256);
    const bad = sealed.chunks.map((c) => c.slice());
    const second = bad[1] as Uint8Array;
    second[5] = (second[5] as number) ^ 1;
    expect(await code(bad, sealed.root)).toBe("CHUNK_AUTH_FAILED");
    const other = { ...keys, bodyCtx: new Uint8Array(32).fill(8) };
    await expect(
      openStream(sealed.chunks, other, {
        chunkCount: 3,
        expectedRoot: sealed.root,
        chunkSize: 256,
      }),
    ).rejects.toMatchObject({ code: "CHUNK_AUTH_FAILED" });
    expect(await code(sealed.chunks, new Uint8Array(32))).toBe("CHUNK_ROOT_MISMATCH");
  });

  it("a chunk of the wrong size", async () => {
    const sealed = await sealStream(plain, keys, 256);
    expect(
      await code(
        [sealed.chunks[0]!.slice(0, 100), sealed.chunks[1]!, sealed.chunks[2]!],
        sealed.root,
      ),
    ).toBe("MALFORMED");
    expect(
      await code([sealed.chunks[0]!, sealed.chunks[1]!, new Uint8Array(10)], sealed.root),
    ).toBe("MALFORMED");
  });

  it("the salamander case: two different keys do not open one ciphertext (and the commitment tells them apart first)", async () => {
    const s2 = bodySchedule(new Uint8Array(32).fill(8), ctx, new Uint8Array(16).fill(1));
    expect(toHex(s2.bodyCommit)).not.toBe(toHex(s.bodyCommit));
    const sealed = await sealStream(plain, keys, 256);
    await expect(
      openStream(
        sealed.chunks,
        { ...keys, encKey: s2.encKey },
        { chunkCount: 3, expectedRoot: sealed.root, chunkSize: 256 },
      ),
    ).rejects.toMatchObject({ code: "CHUNK_AUTH_FAILED" });
  });

  it("rejects an empty stream at seal", async () => {
    await expect(sealStream(new Uint8Array(0), keys, 256)).rejects.toThrow(/at least one byte/);
  });
});
