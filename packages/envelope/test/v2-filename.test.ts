import { describe, expect, it } from "vitest";
import { checkFileName, decodeBundle, encodeBundle } from "../src/v2/bundle.js";
import {
  checkStoredFileName,
  fileNameKey,
  lookAlikeFileNames,
  showFileName,
} from "../src/v2/fileName.js";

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

  it("a bundle is made with only one of two names that look the same", () => {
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
  });

  it("opening keeps the older rule: only the very same name twice is refused", () => {
    const file = (name: string) => ({
      name,
      mime: "text/plain",
      mtime: 0n,
      data: new Uint8Array([1]),
    });
    // same length names, one byte patched, as a bundle someone else made
    const make = (second: string) =>
      encodeBundle({ title: "", message: "", files: [file("a b"), file(second)] }).plaintext;
    const patched = (second: string, at: number, byte: number) => {
      const plaintext = make(second);
      plaintext[Buffer.from(plaintext).indexOf(second) + at] = byte;
      return plaintext;
    };
    expect(decodeBundle(patched("a_b ", 1, 0x20)).files.map((f) => f.info.name)).toEqual([
      "a b",
      "a b ",
    ]);
    expect(() => decodeBundle(patched("a_b", 1, 0x20))).toThrow(/same name/);
    expect(() => decodeBundle(patched("a_b", 1, 0x2f))).toThrow(/not allowed/);
    expect(() => decodeBundle(patched("a_b", 1, 0x01))).toThrow(/not allowed/);
    for (const old of [
      "report" + cp(0x200b) + ".pdf",
      "photo" + cp(0x202e) + "gpj.exe",
      " a",
      ".. ",
    ])
      expect(() => checkStoredFileName(old), JSON.stringify(old)).not.toThrow();
  });

  it("accepts either joiner inside a word of a script that writes it, and refuses them elsewhere", () => {
    for (const name of [
      cp(0x9b0, 0x200d, 0x9cd, 0x9af, 0x9be, 0x9ac) + ".pdf", // Bengali "rab"
      cp(0xcb0, 0x200d, 0xccd, 0xcaf) + ".pdf",
      cp(0x628, 0x200d, 0x628) + ".txt",
      cp(0x628, 0x64e, 0x200c, 0x628) + ".txt", // with a vowel mark before the non-joiner
      cp(0x1019, 0x200c, 0x1019) + ".txt",
      cp(0x915, 0x200c, 0x915) + ".txt",
    ]) {
      expect(ok(name), JSON.stringify(name)).not.toThrow();
      expect(showFileName(name)).toBe(name);
    }
    for (const name of [
      "a" + cp(0x200d) + "b.txt",
      cp(0x628, 0x200c) + "b.txt",
      cp(0x628, 0x200c, 0x915) + ".txt", // two scripts: not inside a word
      cp(0x200d, 0x9b0) + ".txt",
      cp(0x628, 0x200c) + ".txt",
      cp(0x628, 0x200c, 0x200c, 0x628) + ".txt",
      cp(0x661, 0x200c, 0x662) + ".txt", // digits
      "a" + cp(0xfffe) + ".txt",
      "a" + cp(0xfdd0) + ".txt",
      "a" + cp(0x16fe4) + ".txt",
      "a" + cp(0x1d159) + ".txt",
      "a" + cp(0x13441) + ".txt",
    ])
      expect(ok(name), JSON.stringify(name)).toThrow();
  });

  it("finds the names in a list that look the same", () => {
    expect(
      [...lookAlikeFileNames(["a.txt", "b.txt", "a" + cp(0x200b) + ".txt", "a.txt "])].sort(),
    ).toEqual([0, 2, 3]);
    expect(lookAlikeFileNames(["a.txt", "A.txt"]).size).toBe(0);
  });

  it("writes unseen characters out when a name is shown", () => {
    expect(showFileName("photo" + cp(0x202e) + "gpj.exe")).toBe("photo⟨U+202E⟩gpj.exe");
    expect(showFileName(cp(0xfeff) + "a.txt")).toBe("⟨U+FEFF⟩a.txt");
    expect(fileNameKey(" a  " + cp(0x3000) + "b ")).toBe("a b");
  });
});
