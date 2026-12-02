import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import {
  openDocumentViaLink,
  type RoomContext,
  type StreamFile,
  sealDocumentV2,
  sealDocumentV2Streaming,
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
const signer = { ref, secretKey: kp.secretKey };
const MIB = 1 << 20;
const big = (n: number) => {
  const out = new Uint8Array(n);
  for (let o = 0; o < n; o += 65_536)
    crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65_536)));
  return out;
};

const pieces = (data: Uint8Array, step: number): (() => AsyncIterable<Uint8Array>) =>
  async function* () {
    for (let o = 0; o < data.length; o += step)
      yield data.subarray(o, Math.min(data.length, o + step));
  };
const file = (name: string, data: Uint8Array, step = 300_000): StreamFile => ({
  name,
  mime: "application/octet-stream",
  mtime: 5n,
  size: BigInt(data.length),
  stream: pieces(data, step),
});
const code = async (f: () => Promise<unknown>) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};

describe("sealing a document whose files are read as they are needed", () => {
  const a = big(2 * MIB + 12_345);
  const b = rnd(3);
  const c = big(MIB); // a whole chunk

  it("opens like a document sealed in memory, with the same sizes, and keeps no body in memory", async () => {
    const secret = rnd(32);
    const chunks: Uint8Array[] = [];
    const sealed = await sealDocumentV2Streaming({
      ctx,
      signer,
      privacy: 1,
      recipients: [],
      links: [{ mode: 1, secret, expiresAt: 0n }],
      bodyUris: [],
      bundle: {
        title: "t",
        message: "m",
        files: [file("a.bin", a), file("b.bin", b), file("c.bin", c)],
      },
      onBodyChunk: (ct, i) => {
        expect(i).toBe(chunks.length);
        chunks.push(ct);
      },
    });
    expect(sealed.bodyChunks).toEqual([]);
    expect(sealed.manifest.body.chunkCount).toBe(chunks.length);
    expect(sealed.manifest.body.sizePadded).toBe(BigInt(chunks.reduce((n, x) => n + x.length, 0)));

    const whole = await sealDocumentV2({
      ctx,
      signer,
      privacy: 1,
      recipients: [],
      links: [{ mode: 1, secret, expiresAt: 0n }],
      bodyUris: [],
      bundle: {
        title: "t",
        message: "m",
        files: [
          { name: "a.bin", mime: "application/octet-stream", mtime: 5n, data: a },
          { name: "b.bin", mime: "application/octet-stream", mtime: 5n, data: b },
          { name: "c.bin", mime: "application/octet-stream", mtime: 5n, data: c },
        ],
      },
    });
    expect(sealed.manifest.body.sizePadded).toBe(whole.manifest.body.sizePadded);
    expect(sealed.manifest.body.chunkCount).toBe(whole.manifest.body.chunkCount);

    const opened = await openDocumentViaLink({
      envelopeBytes: sealed.envelopeBytes,
      expected: { ...ctx },
      signerKey: () => kp.publicKey,
      bodyChunks: chunks,
      deriveSecret: () => secret.slice(),
    });
    expect(opened.files.map((f) => f.info.name)).toEqual(["a.bin", "b.bin", "c.bin"]);
    expect(Array.from(opened.files[0]?.data ?? [])).toEqual(Array.from(a));
    expect(Array.from(opened.files[1]?.data ?? [])).toEqual(Array.from(b));
    expect(Array.from(opened.files[2]?.data ?? [])).toEqual(Array.from(c));
  });

  it("a file that changes between the hashing read and the sealing read is refused", async () => {
    let reads = 0;
    const flipping: StreamFile = {
      ...file("x.bin", a),
      stream: async function* () {
        reads++;
        const d = a.slice();
        if (reads === 2) d[5] = (d[5] as number) ^ 1; // the second read differs
        yield d;
      },
    };
    expect(
      await code(() =>
        sealDocumentV2Streaming({
          ctx,
          signer,
          privacy: 1,
          recipients: [],
          links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
          bodyUris: [],
          bundle: { title: "t", message: "", files: [flipping] },
          onBodyChunk: () => {},
        }),
      ),
    ).toBe("MALFORMED");
  });

  it("a file shorter or longer than its announced size is refused; a failing sink stops the seal", async () => {
    const lie = (delta: number): StreamFile => ({
      ...file("l.bin", a),
      size: BigInt(a.length + delta),
    });
    for (const d of [1, -1])
      expect(
        await code(() =>
          sealDocumentV2Streaming({
            ctx,
            signer,
            privacy: 1,
            recipients: [],
            links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
            bodyUris: [],
            bundle: { title: "t", message: "", files: [lie(d)] },
            onBodyChunk: () => {},
          }),
        ),
      ).toBe("MALFORMED");
    let seen = 0;
    await expect(
      sealDocumentV2Streaming({
        ctx,
        signer,
        privacy: 1,
        recipients: [],
        links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
        bodyUris: [],
        bundle: { title: "t", message: "", files: [file("a.bin", a)] },
        onBodyChunk: () => {
          if (++seen === 2) throw new Error("disk full");
        },
      }),
    ).rejects.toThrow("disk full");
    expect(seen).toBe(2);
  });
});
