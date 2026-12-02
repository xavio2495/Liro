// dev-4's review probes of the file-name rule. A test marked `it.fails` pins a gap: it states what should hold and does not
// yet; flip it to `it` when it is fixed. The others pin behaviour as it is, so a change is noticed.
import { describe, expect, it } from "vitest";
import { decodeBundle, encodeBundle, encodeHeader } from "../src/v2/bundle.js";
import { concat, u32 } from "../src/v2/crypto.js";
import { checkFileName, fileNameKey } from "../src/v2/fileName.js";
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
  it.fails("a Bengali name with ra, joiner, virama, ya is accepted", () => {
    expect(accepts("র‍্যাব.pdf")).toBe(true);
  });
  it.fails("a Kannada name with ra, joiner, virama, ya is accepted", () => {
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
  it.fails("a noncharacter does not make a second name in a bundle", () => {
    expect(bundles("a.txt", "a￾.txt")).toThrow();
  });
  it.fails("a blank sign does not make a second name in a bundle", () => {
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
  // The rule runs on open too: a recipient of an earlier document with such a name gets nothing at all, not even the
  // other files. (Names with a zero-width space are common in text copied from web pages.)
  it.fails("a document holding a name with a zero-width space still opens", () => {
    expect(decodeBundle(sealedEarlier(["report​.pdf", "b.txt"])).files).toHaveLength(2);
  });
  it.fails("a document holding two names that differ only by their spacing still opens", () => {
    expect(decodeBundle(sealedEarlier(["a b.txt", "a  b.txt"])).files).toHaveLength(2);
  });
});
