// The rules for a file name inside a bundle: a strict one for a bundle being made, and the older one for a bundle being
// opened, so that a document that opened once always opens. It is on its own (no hashing, no codec) so a page can apply it
// when a file is chosen without loading the sealer.
import { V2Error } from "./errors.js";

// Characters a person cannot see, or that reorder what they see: controls, format characters (byte-order mark, zero-width
// characters, bidi controls, soft hyphen, tags), lone surrogates, line and paragraph separators, everything Unicode says to
// leave undrawn (blank letters, variation selectors), noncharacters, and signs that are drawn as nothing (blank braille,
// the Khitan filler, the null notehead, the blank hieroglyphs).
const UNSEEN =
  /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}⠀\u{13441}\u{13442}\u{16FE4}\u{1D159}]/gu;
// The scripts that write the joiner and the non-joiner inside words.
const JOINING_SCRIPTS = [
  ..."Arabic Syriac Nko Mandaic Adlam Hanifi_Rohingya Mongolian Myanmar Khmer".split(" "),
  ..."Devanagari Bengali Gurmukhi Gujarati Oriya Tamil Telugu Kannada Malayalam Sinhala".split(" "),
];
// Where an unseen character changes what is seen, it is part of the name: a joiner between emoji, the emoji variation
// selector after a pictograph or in a keycap, either joiner inside a word of a script that writes it, and either joiner
// after a virama (where it may end the word).
const SEEN_USES = [
  /(?<=\p{Extended_Pictographic}(?:️|\p{Emoji_Modifier})?)‍(?=\p{Extended_Pictographic})/gu,
  /(?<=\p{Extended_Pictographic})️|(?<=[0-9#*])️(?=⃣)/gu,
  /(?<=[्্੍્୍்్್്්])[‌‍]/gu,
  ...JOINING_SCRIPTS.map((script) => {
    const letter = `(?=[\\p{L}\\p{M}])\\p{Script_Extensions=${script}}`;
    return new RegExp(`(?<=${letter})[\\u200C\\u200D](?=${letter})`, "gu");
  }),
];

/** Where in `name` an unseen character stands that changes nothing a person sees, or changes it deceptively. */
function hidden(name: string): Array<{ at: number; char: string }> {
  const found = [...name.matchAll(UNSEEN)];
  if (found.length === 0) return [];
  const used = new Set(SEEN_USES.flatMap((use) => [...name.matchAll(use)].map((m) => m.index)));
  return found.filter((m) => !used.has(m.index)).map((m) => ({ at: m.index, char: m[0] }));
}

/** How a name looks: two names with the same key cannot be told apart by eye. */
export function fileNameKey(name: string): string {
  return name
    .replace(UNSEEN, "")
    .replace(/\p{Zs}+/gu, " ")
    .replace(/^ | $/g, "")
    .normalize("NFC");
}

/** The name with every hidden character written out, as ⟨U+202E⟩: for showing and saving a name someone else chose. */
export function showFileName(name: string): string {
  let out = "";
  let from = 0;
  for (const { at, char } of hidden(name)) {
    const code = (char.codePointAt(0) as number).toString(16).toUpperCase().padStart(4, "0");
    out += `${name.slice(from, at)}⟨U+${code}⟩`;
    from = at + char.length;
  }
  return out + name.slice(from);
}

/** The places in a list of the names that look the same as another name in it. */
export function lookAlikeFileNames(names: readonly string[]): Set<number> {
  const first = new Map<string, number>();
  const alike = new Set<number>();
  names.forEach((name, i) => {
    const key = fileNameKey(name);
    const other = first.get(key);
    if (other === undefined) first.set(key, i);
    else alike.add(other).add(i);
  });
  return alike;
}

/**
 * The rule a bundle is opened by: NFC, 1 to 255 bytes, no separator, NUL or control character, and not "." or "..". It is
 * never made stricter, because documents sealed under it must go on opening.
 */
export function checkStoredFileName(name: string): void {
  const bytes = new TextEncoder().encode(name).length;
  if (name !== name.normalize("NFC")) throw new V2Error("MALFORMED", "a file name is not in NFC");
  if (bytes < 1 || bytes > 255) throw new V2Error("MALFORMED", "a file name has the wrong length");
  if (/[\\/]/.test(name) || /[\x00-\x1f\x7f]/.test(name) || name === "." || name === "..")
    throw new V2Error("MALFORMED", "a file name is not allowed");
}

/**
 * The rule a bundle is made by: the rule it is opened by, and nothing hidden (so a name cannot be shown back to front or
 * carry a difference nobody sees), and it does not look empty, "." or "..".
 */
export function checkFileName(name: string): void {
  checkStoredFileName(name);
  if (["", ".", ".."].includes(fileNameKey(name)))
    throw new V2Error("MALFORMED", "a file name is not allowed");
  if (hidden(name).length > 0)
    throw new V2Error("MALFORMED", "a file name has an invisible or direction-changing character");
}

const SAME_NAME = "two files have the same name, or look as if they do";

/** For a bundle being made: checks `name` and records how it looks; a name that looks like an earlier one is refused. */
export function takeFileName(seen: Set<string>, name: string): void {
  checkFileName(name);
  const key = fileNameKey(name);
  if (seen.has(key)) throw new V2Error("MALFORMED", SAME_NAME);
  seen.add(key);
}

/** For a bundle being opened: checks `name` by the older rule; only the very same name twice is refused. */
export function takeStoredFileName(seen: Set<string>, name: string): void {
  checkStoredFileName(name);
  if (seen.has(name)) throw new V2Error("MALFORMED", "two files have the same name");
  seen.add(name);
}
