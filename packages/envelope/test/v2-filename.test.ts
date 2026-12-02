import { describe, expect, it } from "vitest";
import { checkFileName, decodeBundle, encodeBundle } from "../src/v2/bundle.js";
import { fileNameKey, showFileName } from "../src/v2/fileName.js";

const ok = (n: string) => () => checkFileName(n);
const cp = (...c: number[]) => String.fromCodePoint(...c);

describe("a file name carries nothing a person cannot see", () => {
  it("accepts ordinary names, other scripts, and the invisible characters that change what is seen", () => {
    for (const name of [
      "a.txt",
      "quarterly report (final).pdf",
      "résumé.docx",
      "報告書.pdf",
      // a family joined by zero-width joiners, a heart with its emoji selector, a keycap, a skin tone then a joiner
      cp(0x1f468, 0x200d, 0x1f469, 0x200d, 0x1f467) + ".png",
      cp(0x2764, 0xfe0f) + ".png",
      cp(0x31, 0xfe0f, 0x20e3) + ".png",
      cp(0x1f469, 0x1f3fd, 0x200d, 0x1f4bb) + ".txt",
      // the non-joiner between Arabic letters
      cp(0x645, 0x6cc, 0x200c, 0x62e, 0x648, 0x627, 0x647, 0x645) + ".txt",
    ])
      expect(ok(name), JSON.stringify(name)).not.toThrow();
  });

  it("refuses byte-order marks, zero-width and other invisible characters, and bidi controls", () => {
    const invisible = [
      0xfeff, 0x200b, 0x200c, 0x200d, 0x2060, 0x00ad, 0x180e, 0x034f, 0x115f, 0x3164, 0xffa0,
      0x2800, 0x200e, 0x200f, 0x061c, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067,
      0x2068, 0x2069, 0xfe0f, 0xfe00, 0xe0041, 0xe0100, 0x2028, 0x2029, 0x0085, 0x009f, 0x007f,
      0x0009,
    ];
    for (const c of invisible) {
      for (const name of [cp(c) + "a.txt", "a" + cp(c) + ".txt", "a.txt" + cp(c)])
        expect(ok(name), `U+${c.toString(16)} in ${JSON.stringify(name)}`).toThrow();
    }
    // the classic disguise: "gpj.exe" shown backwards
    expect(ok("photo" + cp(0x202e) + "gpj.exe")).toThrow();
    // a joiner that joins nothing, between two emoji and a letter
    expect(ok(cp(0x1f468, 0x200d) + "a")).toThrow();
  });

  it("accepts either joiner after a virama, and spaces other than the ordinary one", () => {
    for (const name of [
      cp(0xdc1, 0xdca, 0x200d, 0xdbb, 0xdd3) + ".pdf", // Sinhala "sri"
      cp(0x915, 0x94d, 0x200c, 0x937) + ".txt",
      cp(0xd28, 0xd4d, 0x200d) + ".txt",
      "Screenshot at 10.00" + cp(0x202f) + "AM.png",
      cp(0x5831) + cp(0x3000) + "1.pdf",
      "report .pdf",
    ])
      expect(ok(name), JSON.stringify(name)).not.toThrow();
  });

  it("keeps the older rules: separators, NUL, dots, length, normal form, and nothing that looks empty", () => {
    for (const name of [
      "a/b",
      "a\\b",
      "a\0b",
      ".",
      "..",
      " ..",
      "",
      "   ",
      "x".repeat(256),
      "é".normalize("NFD"),
    ])
      expect(ok(name), JSON.stringify(name)).toThrow();
  });

  it("a bundle holds only one of two names that look the same, when made and when read", () => {
    const file = (name: string) => ({
      name,
      mime: "text/plain",
      mtime: 0n,
      data: new Uint8Array([1]),
    });
    const make = (a: string, b: string) => () =>
      encodeBundle({ title: "", message: "", files: [file(a), file(b)] });
    const pairs: Array<[string, string]> = [
      ["a b.txt", "a" + cp(0xa0) + "b.txt"],
      ["a b.txt", "a  b.txt"],
      ["a.txt", "a.txt "],
      ["a.txt", " a.txt"],
      [cp(0x2764) + ".png", cp(0x2764, 0xfe0f) + ".png"],
      [cp(0x627, 0x628) + ".txt", cp(0x627, 0x200c, 0x628) + ".txt"],
    ];
    for (const [a, b] of pairs) expect(make(a, b), JSON.stringify([a, b])).toThrow(/same name/);
    expect(make("a.txt", "b.txt")).not.toThrow();
    // a reader holds a bundle someone else made to the same rule: same length names, one byte patched
    const { plaintext } = encodeBundle({
      title: "",
      message: "",
      files: [file("a b"), file("a_b ")],
    });
    const at = Buffer.from(plaintext).indexOf("a_b ");
    plaintext[at + 1] = 0x20;
    expect(() => decodeBundle(plaintext)).toThrow(/same name/);
  });

  it("writes unseen characters out when a name is shown", () => {
    expect(showFileName("photo" + cp(0x202e) + "gpj.exe")).toBe("photo[U+202E]gpj.exe");
    expect(showFileName(cp(0xfeff) + "a.txt")).toBe("[U+FEFF]a.txt");
    expect(fileNameKey(" a  " + cp(0x3000) + "b ")).toBe("a b");
  });
});
