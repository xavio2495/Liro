// dev-4's review probes of the file-name rule. A test marked `it.fails` pins a gap: it states what should hold and does not
// yet; flip it to `it` when it is fixed. The others pin behaviour as it is, so a change is noticed.
import { describe, expect, it } from "vitest";
import { decodeBundle, encodeBundle, encodeHeader } from "../src/v2/bundle.js";
import { concat, u32 } from "../src/v2/crypto.js";
import {
  checkFileName,
  checkStoredFileName,
  fileNameKey,
  takeStoredFileName,
} from "../src/v2/fileName.js";
import { padme } from "../src/v2/padding.js";

const accepts = (name: string) => {
  try {
    checkFileName(name);
    return true;
  } catch {
    return false;
  }
};
const file = (name: string) => ({ name, mime: "text/plain", mtime: 0n, data: new Uint8Array(0) });
const bundles = (a: string, b: string) => () =>
  encodeBundle({ title: "t", message: "", files: [file(a), file(b)] });

describe("names people really have", () => {
  // Bengali and Kannada write "ra with ya-phala" with the joiner BEFORE the virama: ra, ZWJ, virama, ya.
  // It changes what is seen, so it belongs to the same family the rule means to keep ("র‍্যাব" is an everyday word).
  it("a Bengali name with ra, joiner, virama, ya is accepted", () => {
    expect(accepts("র‍্যাব.pdf")).toBe(true);
  });
  it("a Kannada name with ra, joiner, virama, ya is accepted", () => {
    expect(accepts("ರ‍್ಯ.pdf")).toBe(true);
  });
  it("the joiner after a virama is kept (Sinhala, Devanagari), as are emoji and Persian uses", () => {
    for (const n of [
      "ක්‍ය.pdf",
      "र्‍य.pdf",
      "می‌روم.pdf",
      "\u{1F3F3}️‍\u{1F308}.png",
      "\u{1F469}\u{1F3FD}‍⚕️.png",
    ])
      expect(accepts(n), n).toBe(true);
  });
  it("some uses that change what is seen are refused all the same: regional flags, ideographic variants, text-style symbols", () => {
    for (const n of [
      "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}.pdf",
      "葛\u{E0100}.pdf",
      "I❤︎.txt",
    ])
      expect(accepts(n), n).toBe(false);
  });
});

describe("two names that look the same", () => {
  // Nothing is drawn for these, and none is a control, a format character or default-ignorable.
  it("a noncharacter does not make a second name in a bundle", () => {
    expect(bundles("a.txt", "a￾.txt")).toThrow();
  });
  it("a blank sign does not make a second name in a bundle", () => {
    // Khitan small script filler, musical null notehead
    expect(bundles("a.txt", "a\u{16FE4}.txt")).toThrow();
    expect(bundles("b.txt", "b\u{1D159}.txt")).toThrow();
  });
  it("a joiner between pictographs that do not combine is accepted, and counts as the same name", () => {
    expect(accepts("©‍©.txt")).toBe(true);
    expect(bundles("©©.txt", "©‍©.txt")).toThrow();
  });
  it("spacing of any width counts as the same name", () => {
    expect(fileNameKey("a b.txt")).toBe(fileNameKey(" a  b.txt "));
  });
});

describe("documents sealed before the rule", () => {
  /** The bytes an earlier sealer wrote: the same layout, with a name it allowed and the rule now refuses. */
  const sealedEarlier = (names: string[]) => {
    const header = encodeHeader({
      title: "t",
      message: "",
      files: names.map((name) => ({
        name,
        mime: "text/plain",
        size: 0n,
        mtime: 0n,
        offset: 0n,
        sha3: new Uint8Array(
          Buffer.from("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", "hex"),
        ),
      })),
    });
    const used = concat(u32(header.length), header);
    const out = new Uint8Array(padme(used.length));
    out.set(used);
    return out;
  };
  it("the helper builds a bundle this version opens when the names pass", () => {
    expect(decodeBundle(sealedEarlier(["a.txt", "b.txt"])).files).toHaveLength(2);
  });
  // Opening keeps the older rule: an earlier document with such a name still opens, with all its files. (Names with a
  // zero-width space are common in text copied from web pages.)
  it("a document holding a name with a zero-width space still opens", () => {
    expect(decodeBundle(sealedEarlier(["report​.pdf", "b.txt"])).files).toHaveLength(2);
  });
  it("a document holding two names that differ only by their spacing still opens", () => {
    expect(decodeBundle(sealedEarlier(["a b.txt", "a  b.txt"])).files).toHaveLength(2);
  });
});

describe("opening accepts exactly what was accepted before the rule", () => {
  /** The check as it stood before any of the new rules, copied here so it cannot drift with the code under test. */
  const before = (name: string): boolean => {
    const bytes = new TextEncoder().encode(name).length;
    if (name !== name.normalize("NFC")) return false;
    if (bytes < 1 || bytes > 255) return false;
    return !(/[\\/\0]/.test(name) || /[\x00-\x1f\x7f]/.test(name) || name === "." || name === "..");
  };
  const now = (name: string): boolean => {
    try {
      checkStoredFileName(name);
      return true;
    } catch {
      return false;
    }
  };
  const alphabet = [
    ..."aZ9 ._-/\\\u0000\u0009\u001f\u007f\u0085 ­́͏​‌‍ ‮⠀",
    ..."ㅤ️﻿￾র্م 　é",
    "é",
    "\u{1F3F4}",
    "\u{E0067}",
    "\u{E0100}",
    "\u{16FE4}",
    "\u{1D159}",
    "\ud800",
  ];
  it("the same names, over random mixtures of the awkward characters", () => {
    let seed = 7;
    const rand = (n: number) => {
      seed = (seed * 48271) % 2147483647;
      return seed % n;
    };
    let accepted = 0;
    for (let i = 0; i < 40_000; i++) {
      let name = "";
      const length = i % 500 === 0 ? 90 + rand(60) : rand(6);
      for (let j = 0; j < length; j++) name += alphabet[rand(alphabet.length)] as string;
      expect(now(name), JSON.stringify(name)).toBe(before(name));
      if (now(name)) accepted++;
    }
    expect(accepted).toBeGreaterThan(1000);
  });
  it("and a pair of names is refused only when they are the very same", () => {
    for (const [a, b] of [
      ["a.txt", "a﻿.txt"],
      ["a b", "a  b"],
      [" a", "a"],
      ["\u{1F3F4}\u{E0067}", "\u{1F3F4}"],
    ] as const) {
      const seen = new Set<string>();
      takeStoredFileName(seen, a);
      expect(() => takeStoredFileName(seen, b)).not.toThrow();
      expect(() => takeStoredFileName(seen, b)).toThrow();
    }
  });
});

describe("the sealer's joiner rule", () => {
  it("a joiner outside a joining script, doubled, or between two different scripts is refused", () => {
    for (const n of ["a‍b", "a‌b", "ক‍‍খ", "ক‍م", "‍ক", "ক‍.pdf"])
      expect(accepts(n), JSON.stringify(n)).toBe(false);
  });
  it("a joiner inside a word of a joining script is accepted, and cannot make a second name in a bundle", () => {
    expect(accepts("ক‍খ.pdf")).toBe(true);
    expect(bundles("কখ.pdf", "ক‍খ.pdf")).toThrow();
  });
});
