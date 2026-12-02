// The rule for a file name inside a bundle. It is on its own (no hashing, no codec) so a page can apply it when a file is
// chosen without loading the sealer.
import { V2Error } from "./errors.js";

// Characters a person cannot see, or that reorder what they see: controls, format characters (byte-order mark, zero-width
// characters, bidi controls, soft hyphen, tags), lone surrogates, line and paragraph separators, everything Unicode says to
// leave undrawn (blank letters, variation selectors) and the blank braille pattern.
const UNSEEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}⠀]/gu;
// Where one of them changes what is seen, it is part of the name: a joiner between emoji, the emoji variation selector after
// a pictograph or in a keycap, the non-joiner between Arabic letters, and either joiner after a virama in Indic scripts.
const SEEN_USES = [
  /(?<=\p{Extended_Pictographic}(?:️|\p{Emoji_Modifier})?)‍(?=\p{Extended_Pictographic})/gu,
  /(?<=\p{Extended_Pictographic})️|(?<=[0-9#*])️(?=⃣)/gu,
  /(?<=\p{Script=Arabic}\p{M}*)‌(?=\p{Script=Arabic})/gu,
  /(?<=[्্੍્୍்్್്්])[‌‍]/gu,
];

/** How a name looks: two names with the same key cannot be told apart by eye, so a bundle holds only one of them. */
export function fileNameKey(name: string): string {
  return name
    .replace(/[‌‍️]/g, "")
    .replace(/\p{Zs}+/gu, " ")
    .replace(/^ | $/g, "")
    .normalize("NFC");
}

/** The name with every unseen character written out, for telling a person what is wrong with it. */
export function showFileName(name: string): string {
  return name.replace(
    UNSEEN,
    (c) => `[U+${(c.codePointAt(0) as number).toString(16).toUpperCase().padStart(4, "0")}]`,
  );
}

/**
 * A name is NFC, 1 to 255 bytes, with no separator and nothing unseen (so a name cannot be shown back to front or carry a
 * hidden difference), and does not look empty, "." or "..".
 */
export function checkFileName(name: string): void {
  const bytes = new TextEncoder().encode(name).length;
  if (name !== name.normalize("NFC")) throw new V2Error("MALFORMED", "a file name is not in NFC");
  if (bytes < 1 || bytes > 255) throw new V2Error("MALFORMED", "a file name has the wrong length");
  if (/[\\/]/.test(name) || ["", ".", ".."].includes(fileNameKey(name)))
    throw new V2Error("MALFORMED", "a file name is not allowed");
  const rest = SEEN_USES.reduce((s, use) => s.replace(use, ""), name);
  if (rest.search(UNSEEN) >= 0)
    throw new V2Error("MALFORMED", "a file name has an invisible or direction-changing character");
}

/** Checks `name` and records how it looks in `seen`; a name that looks like one already there is refused. */
export function takeFileName(seen: Set<string>, name: string): void {
  checkFileName(name);
  const key = fileNameKey(name);
  if (seen.has(key))
    throw new V2Error("MALFORMED", "two files have the same name, or look as if they do");
  seen.add(key);
}
