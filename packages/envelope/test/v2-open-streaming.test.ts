import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { encodeBundle } from "../src/v2/bundle.js";
import {
  type BodySink,
  bundleSplitter,
  openDocumentViaLinkStreaming,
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
const code = async (f: () => Promise<unknown> | unknown) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const file = (name: string, data: Uint8Array) => ({ name, mime: "x/y", mtime: 1n, data });
const collector = () => {
  const files: Uint8Array[][] = [];
  const events: string[] = [];
  const sink: BodySink = {
    onHeader: (h) => {
      events.push("header");
      for (const _ of h.files) files.push([]);
    },
    onData: (i, p) => {
      events.push("data");
      (files[i] as Uint8Array[]).push(p.slice());
    },
  };
  const join = (i: number) => {
    const parts = files[i] as Uint8Array[];
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return out;
  };
  return { sink, files, events, join };
};
const feed = async (plain: Uint8Array, step: number, sink: BodySink) => {
  const s = bundleSplitter(sink);
  for (let o = 0; o < plain.length; o += step)
    await s.push(plain.subarray(o, Math.min(plain.length, o + step)));
  return s.finish();
};

describe("the bundle splitter", () => {
  const a = big(5000);
  const z = new Uint8Array(0);
  const c = big(70_000);
  c[c.length - 1] = 1; // so the end of the data is findable below
  const { plaintext } = encodeBundle({
    title: "t",
    message: "m",
    files: [file("a.bin", a), file("empty.bin", z), file("c.bin", c)],
  });

  it.each([1, 7, 4096, 1 << 20])(
    "yields every file's exact bytes whatever the piece size (%i)",
    async (step) => {
      const k = collector();
      const h = await feed(plaintext, step, k.sink);
      expect(h.files.map((f) => f.name)).toEqual(["a.bin", "empty.bin", "c.bin"]);
      expect(k.events[0]).toBe("header");
      expect(Array.from(k.join(0))).toEqual(Array.from(a));
      expect(k.join(1).length).toBe(0);
      expect(Array.from(k.join(2))).toEqual(Array.from(c));
    },
  );

  it("refuses a flipped file byte, non-zero padding, a truncated body and a body padded to the wrong length", async () => {
    const filesEnd = (() => {
      let used = plaintext.length;
      while (used > 0 && plaintext[used - 1] === 0) used--;
      return used;
    })();
    const f1 = plaintext.slice();
    f1[filesEnd - 5] = (f1[filesEnd - 5] as number) ^ 1;
    expect(await code(() => feed(f1, 4096, collector().sink))).toBe("CHUNK_AUTH_FAILED");
    if (plaintext.length > filesEnd) {
      const dirty = plaintext.slice();
      dirty[plaintext.length - 1] = 1;
      expect(await code(() => feed(dirty, 4096, collector().sink))).toBe("PADDING_NOT_ZERO");
    }
    expect(
      await code(() => feed(plaintext.subarray(0, filesEnd - 10), 4096, collector().sink)),
    ).toBe("MALFORMED");
    const longer = new Uint8Array(plaintext.length + 64);
    longer.set(plaintext);
    expect(await code(() => feed(longer, 4096, collector().sink))).toBe("MALFORMED");
    expect(await code(() => feed(plaintext.subarray(0, 3), 1, collector().sink))).toBe("MALFORMED");
  });

  it("a header length past the cap is refused before anything is buffered", async () => {
    const bad = new Uint8Array(64);
    new DataView(bad.buffer).setUint32(0, 0xffff_fff0);
    expect(await code(() => feed(bad, 8, collector().sink))).toBe("MALFORMED");
  });
});

describe("opening a document straight into a sink", () => {
  const secret = rnd(32);
  const files = [file("one.bin", big((1 << 20) + 5000)), file("two.bin", big(300_000))];
  const seal = () =>
    sealDocumentV2({
      ctx,
      signer: { ref, secretKey: kp.secretKey },
      privacy: 1,
      recipients: [],
      links: [{ mode: 1, secret, expiresAt: 0n }],
      bodyUris: [],
      bundle: { title: "t", message: "m", files },
    });
  const open = (d: Awaited<ReturnType<typeof seal>>, sink: BodySink, chunks = d.bodyChunks) =>
    openDocumentViaLinkStreaming({
      envelopeBytes: d.envelopeBytes,
      expected: { ...ctx },
      signerKey: () => kp.publicKey,
      bodyChunks: chunks,
      deriveSecret: () => secret.slice(),
      sink,
    });

  it("delivers the same bytes as the in-memory open, in pieces no larger than a chunk", async () => {
    const d = await seal();
    const k = collector();
    const sizes: number[] = [];
    const sink: BodySink = {
      ...k.sink,
      onData: (i, p) => (sizes.push(p.length), k.sink.onData(i, p)),
    };
    const r = await open(d, sink);
    expect(r.header.files.map((f) => f.name)).toEqual(["one.bin", "two.bin"]);
    expect(Array.from(k.join(0))).toEqual(Array.from(files[0]?.data ?? []));
    expect(Array.from(k.join(1))).toEqual(Array.from(files[1]?.data ?? []));
    expect(Math.max(...sizes)).toBeLessThanOrEqual(1 << 20);
  });

  it("refuses a tampered chunk, a missing chunk and a swapped pair, each with a typed error", async () => {
    const d = await seal();
    const tampered = d.bodyChunks.map((c) => c.slice());
    (tampered[1] as Uint8Array)[100] = ((tampered[1] as Uint8Array)[100] as number) ^ 1;
    expect(await code(() => open(d, collector().sink, tampered))).toBe("CHUNK_AUTH_FAILED");
    expect(await code(() => open(d, collector().sink, d.bodyChunks.slice(0, -1)))).toBe(
      "TRUNCATED",
    );
    const swapped = [...d.bodyChunks];
    [swapped[0], swapped[1]] = [swapped[1] as Uint8Array, swapped[0] as Uint8Array];
    // a short chunk in front of a full one is the wrong size before it is ever decrypted
    expect(await code(() => open(d, collector().sink, swapped))).toBe("MALFORMED");
  });

  it("a sink that fails stops the open, and the failure is the sink's own", async () => {
    const d = await seal();
    const k = collector();
    await expect(
      open(d, {
        ...k.sink,
        onData: () => {
          throw new Error("disk full");
        },
      }),
    ).rejects.toThrow("disk full");
  });

  it("a wrong secret never reaches the sink", async () => {
    const d = await seal();
    const k = collector();
    expect(
      await code(() =>
        openDocumentViaLinkStreaming({
          envelopeBytes: d.envelopeBytes,
          expected: { ...ctx },
          signerKey: () => kp.publicKey,
          bodyChunks: d.bodyChunks,
          deriveSecret: () => rnd(32),
          sink: k.sink,
        }),
      ),
    ).toBe("BAD_PASSWORD");
    expect(k.events).toEqual([]);
  });
});
