import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import {
  chunksOfFile,
  openFileIndexViaLink,
  openFileViaLink,
  type RoomContext,
  sealDocumentV2,
} from "../src/v2/document.js";
import { isV2Error } from "../src/v2/errors.js";
import type { SignerRef } from "../src/v2/manifest.js";
import { rnd } from "./support/v2-fixtures.js";

const ctx: RoomContext = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  contract: rnd(20),
  roomId: rnd(32),
  appId: "liro",
  purpose: "dataroom/doc",
};
const kp = mldsa87.keygen();
const ref: SignerRef = { kind: 1, account: `qor1${"q".repeat(38)}` };
const big = (n: number) => {
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65_536)
    crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65_536)));
  return out;
};
const code = async (f: () => Promise<unknown>) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const MIB = 1 << 20;
const data = [big(MIB + MIB / 2), big(10), big(2 * MIB + 200_000), new Uint8Array(0), big(5)];
const names = ["a.bin", "b.bin", "c.bin", "empty.bin", "e.bin"];

describe("opening one file of a body", async () => {
  const secret = rnd(32);
  const d = await sealDocumentV2({
    ctx,
    signer: { ref, secretKey: kp.secretKey },
    privacy: 1,
    recipients: [],
    links: [{ mode: 1, secret, expiresAt: 0n }],
    bodyUris: [],
    fileIndex: true,
    bundle: {
      title: "t",
      message: "",
      files: data.map((x, i) => ({ name: names[i] as string, mime: "x/y", mtime: 1n, data: x })),
    },
  });
  const common = {
    envelopeBytes: d.envelopeBytes,
    expected: { ...ctx },
    signerKey: () => kp.publicKey,
    deriveSecret: () => secret.slice(),
  };
  const list = await openFileIndexViaLink({
    ...common,
    fileIndexChunks: d.fileIndexBlob?.chunks as Uint8Array[],
    leadingBodyChunks: d.bodyChunks.slice(0, 1),
  });
  const wire = MIB + 16;
  const slice = (fileIndex: number) => {
    const r = chunksOfFile(list.header, list.prefixLength, fileIndex, {
      chunkCount: d.manifest.body.chunkCount,
      sizePadded: Number(d.manifest.body.sizePadded),
    });
    return { r, chunks: d.bodyChunks.slice(r.firstChunk, r.lastChunk + 1) };
  };
  const open = async (
    i: number,
    chunks: Uint8Array[],
    over: Partial<{ header: typeof list.header; secret: Uint8Array; unchecked: boolean }> = {},
  ) => {
    const out: Uint8Array[] = [];
    await openFileViaLink({
      ...common,
      ...(over.secret ? { deriveSecret: () => (over.secret as Uint8Array).slice() } : {}),
      list: {
        ...list,
        header: over.header ?? list.header,
        ...(over.unchecked ? { checkedAgainstFile: false } : {}),
      },
      fileIndex: i,
      chunks,
      onData: (p) => void out.push(p.slice()),
    });
    const all = new Uint8Array(out.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of out) {
      all.set(p, o);
      o += p.length;
    }
    return all;
  };

  it("each file comes back exactly, from only the chunks that cover it", async () => {
    for (let i = 0; i < data.length; i++) {
      const { r, chunks } = slice(i);
      const got = await open(i, chunks);
      expect(Array.from(got), names[i]).toEqual(Array.from(data[i] as Uint8Array));
      if (data[i]?.length) {
        expect(chunks.length).toBe(r.lastChunk - r.firstChunk + 1);
        expect(r.wireEnd - r.wireStart).toBe(chunks.reduce((n, c) => n + c.length, 0));
      }
    }
    // the big third file does not need the first chunk: the read really is selective
    expect(slice(2).r.firstChunk).toBeGreaterThan(0);
    expect(slice(1).chunks.length).toBeLessThanOrEqual(2);
    void wire;
  });

  it("a tampered chunk, a chunk from the wrong place, missing chunks and a wrong header hash are each refused", async () => {
    const { chunks } = slice(2);
    const bad = chunks.map((c) => c.slice());
    (bad[0] as Uint8Array)[50] = ((bad[0] as Uint8Array)[50] as number) ^ 1;
    expect(await code(() => open(2, bad))).toBe("CHUNK_AUTH_FAILED");
    const wrongPlace = slice(0).chunks.concat(slice(0).chunks).slice(0, chunks.length);
    expect(await code(() => open(2, wrongPlace))).toBe("CHUNK_AUTH_FAILED");
    expect(await code(() => open(2, chunks.slice(0, -1)))).toBe("TRUNCATED");
    const lie = structuredClone(list.header);
    (lie.files[2] as { sha3: Uint8Array }).sha3 = rnd(32);
    expect(await code(() => open(2, chunks, { header: lie }))).toBe("CHUNK_AUTH_FAILED");
  });

  it("a list that was not checked against the file is refused; a size that disagrees with the data fails its hash", async () => {
    expect(await code(() => open(0, slice(0).chunks, { unchecked: true }))).toBe("MALFORMED");
    const shorter = structuredClone(list.header);
    (shorter.files[1] as { size: bigint }).size = 3n; // announced smaller than the file: the hash cannot match
    expect(await code(() => open(1, slice(1).chunks, { header: shorter }))).toBe(
      "CHUNK_AUTH_FAILED",
    );
    const past = structuredClone(list.header);
    (past.files[4] as { size: bigint }).size = 50_000_000n; // past the end of the body
    expect(await code(() => open(4, slice(4).chunks, { header: past }))).toBe("MALFORMED");
  });

  it("a wrong link secret never decrypts anything", async () => {
    expect(await code(() => open(0, slice(0).chunks, { secret: rnd(32) }))).toBe("BAD_PASSWORD");
  });

  it("the chunk range arithmetic fits files that sit exactly on chunk boundaries and at the very end", () => {
    const h = {
      title: "",
      message: "",
      files: [
        { name: "x", mime: "", size: 100n, mtime: 0n, offset: 0n, sha3: new Uint8Array(32) },
        {
          name: "y",
          mime: "",
          size: BigInt(MIB),
          mtime: 0n,
          offset: 100n,
          sha3: new Uint8Array(32),
        },
      ],
    };
    const r0 = chunksOfFile(h, MIB - 100, 0, { chunkCount: 3, sizePadded: 3 * wire });
    expect([r0.firstChunk, r0.lastChunk]).toEqual([0, 0]); // ends exactly at the chunk's end
    const r1 = chunksOfFile(h, MIB - 100, 1, { chunkCount: 3, sizePadded: 3 * wire });
    expect([r1.firstChunk, r1.lastChunk]).toEqual([1, 1]); // starts exactly on a boundary, fills exactly one chunk
    expect(() => chunksOfFile(h, 0, 5, { chunkCount: 1, sizePadded: wire })).toThrow();
  });
});
