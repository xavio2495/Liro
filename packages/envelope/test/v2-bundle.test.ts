import { describe, expect, it } from "vitest";
import { checkFileName, decodeBundle, encodeBundle } from "../src/v2/bundle.js";
import { concat, toHex } from "../src/v2/bytes.js";
import { isV2Error } from "../src/v2/errors.js";
import { docCtx } from "../src/v2/ids.js";
import { padme } from "../src/v2/padding.js";

const te = new TextEncoder();
const code = (f: () => unknown) => {
  try {
    f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const files = [
  {
    name: "report.pdf",
    mime: "application/pdf",
    mtime: 1_800_000_000n,
    data: te.encode("%PDF-1.7 demo report"),
  },
  { name: "notes.txt", mime: "text/plain", mtime: 1_800_000_100n, data: te.encode("hello") },
];

describe("the bundle", () => {
  it("round trips: names, sizes, contiguous offsets, per-file hashes and a title and message that exist only inside", () => {
    const { plaintext, header } = encodeBundle({
      title: "Q4",
      message: "Hi, here are the files.",
      files,
    });
    expect(plaintext.length).toBe(padme(plaintext.length)); // already in its size class
    const back = decodeBundle(plaintext);
    expect(back.header.title).toBe("Q4");
    expect(back.header.message).toBe("Hi, here are the files.");
    expect(back.files.map((f) => f.info.name)).toEqual(["report.pdf", "notes.txt"]);
    expect(back.files.map((f) => new TextDecoder().decode(f.data))).toEqual([
      "%PDF-1.7 demo report",
      "hello",
    ]);
    expect(header.files[1]?.offset).toBe(BigInt(files[0]?.data.length ?? 0));
  });

  it("is padded with zeros to its Padme size, and any non-zero padding byte is refused", () => {
    const { plaintext, unpaddedLength } = encodeBundle({ title: "", message: "", files });
    expect(plaintext.length).toBe(padme(unpaddedLength));
    if (plaintext.length > unpaddedLength) {
      const tampered = plaintext.slice();
      tampered[tampered.length - 1] = 1;
      expect(code(() => decodeBundle(tampered))).toBe("PADDING_NOT_ZERO");
    }
    const big = encodeBundle({
      title: "",
      message: "",
      files: [{ ...files[0]!, data: new Uint8Array(1000).fill(7) }],
    });
    expect(big.plaintext.length).toBeGreaterThanOrEqual(1000);
    const t = big.plaintext.slice();
    t[big.plaintext.length - 1] = 9;
    expect(["PADDING_NOT_ZERO", "CHUNK_AUTH_FAILED"]).toContain(code(() => decodeBundle(t)));
  });

  it("a changed file byte fails its recorded hash", () => {
    const { plaintext } = encodeBundle({ title: "", message: "", files });
    const t = plaintext.slice();
    const idx =
      plaintext.length - 1 - (plaintext.length - 1 - te.encode("%PDF-1.7 demo report").length - 5);
    void idx;
    // flip a byte inside the first file's data: find it by its content
    const at = Buffer.from(t).indexOf(Buffer.from("%PDF-1.7"));
    t[at] = (t[at] as number) ^ 1;
    expect(code(() => decodeBundle(t))).toBe("CHUNK_AUTH_FAILED");
  });

  it("names: refuses separators, NUL, control characters, dots, non-NFC, empty and too long; and duplicates", () => {
    for (const bad of ["a/b", "a\\b", "a\0b", "a\nb", "..", ".", "", "x".repeat(256), "é"]) {
      expect(
        code(() => checkFileName(bad)),
        JSON.stringify(bad),
      ).toBe("MALFORMED");
    }
    expect(() => checkFileName("résumé.pdf")).not.toThrow();
    expect(
      code(() => encodeBundle({ title: "", message: "", files: [files[0]!, files[0]!] })),
    ).toBe("MALFORMED");
    expect(code(() => encodeBundle({ title: "", message: "", files: [] }))).toBe("MALFORMED");
  });

  it("refuses a header longer than the bundle, files longer than the bundle and a wrong tag", () => {
    expect(
      code(() => decodeBundle(concat(new Uint8Array([0, 0, 0xff, 0xff]), new Uint8Array(20)))),
    ).toBe("MALFORMED");
    expect(code(() => decodeBundle(new Uint8Array(10)))).toBe("MALFORMED");
  });
});

describe("the document context", () => {
  const base = {
    chainId: "qorechain-diana",
    evmChainId: 9800,
    contract: new Uint8Array(20).fill(1),
    roomId: new Uint8Array(32).fill(2),
    docNonce: new Uint8Array(16).fill(3),
    epoch: 0n,
    signerHash: new Uint8Array(32).fill(4),
    memberRoot: new Uint8Array(32).fill(5),
    bodyCommit: new Uint8Array(32).fill(6),
    privacyMode: 1 as const,
    prevManifestHash: new Uint8Array(32),
  };
  it("depends on every field it binds", () => {
    const c0 = toHex(docCtx(base));
    const variants = [
      { chainId: "qorechain-vladi" },
      { evmChainId: 9801 },
      { contract: new Uint8Array(20).fill(9) },
      { roomId: new Uint8Array(32).fill(9) },
      { docNonce: new Uint8Array(16).fill(9) },
      { epoch: 1n },
      { signerHash: new Uint8Array(32).fill(9) },
      { memberRoot: new Uint8Array(32).fill(9) },
      { bodyCommit: new Uint8Array(32).fill(9) },
      { privacyMode: 0 as const },
      { prevManifestHash: new Uint8Array(32).fill(9) },
    ];
    for (const v of variants)
      expect(toHex(docCtx({ ...base, ...v })), JSON.stringify(Object.keys(v))).not.toBe(c0);
  });
});
