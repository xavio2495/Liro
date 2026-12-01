// A generated password for a link: words from a fixed list, never typed by the sender. The sender copies it and
// sends it separately from the link. 2,048 words are 11 bits each, so 7 words are 77 bits (above the 70-bit floor the
// envelope spec sets for passwords that protect a public wrapped key). Words are drawn with the browser's random
// source, with no bias: 2,048 divides 65,536 exactly, so the low 11 bits of a random 16-bit value are uniform.
import { WORDLIST } from './wordlist.ts';

export const WORD_BITS = Math.log2(WORDLIST.length); // 11
export const PASSPHRASE_WORDS = 7;
export const PASSPHRASE_BITS = WORD_BITS * PASSPHRASE_WORDS; // 77
export const MIN_PASSWORD_BITS = 70;

export function generatePassphrase(
	words = PASSPHRASE_WORDS,
	rng: (n: number) => Uint16Array = randomU16
): string {
	if (WORDLIST.length !== 2048)
		throw new Error('the word list must have exactly 2,048 words for the unbiased draw');
	if (!Number.isInteger(words) || words * WORD_BITS < MIN_PASSWORD_BITS) {
		throw new Error(
			`a passphrase needs at least ${Math.ceil(MIN_PASSWORD_BITS / WORD_BITS)} words`
		);
	}
	return Array.from(rng(words), (v) => WORDLIST[v & 0x7ff]).join('-');
}

function randomU16(n: number): Uint16Array {
	return crypto.getRandomValues(new Uint16Array(n));
}

/** Bits of entropy of a passphrase made of this many list words. */
export const passphraseBits = (words: number) => words * WORD_BITS;

/** True when the text is exactly `words` list words joined by '-' (what the page accepts back at the password prompt). */
export function isPassphrase(text: string, words = PASSPHRASE_WORDS): boolean {
	const parts = text.trim().toLowerCase().split('-');
	return parts.length === words && parts.every((p) => WORDLIST.includes(p));
}

/** Tolerant input for the password field: spaces, commas or dashes between words, any case. */
export const normalisePassphrase = (text: string) =>
	text
		.trim()
		.toLowerCase()
		.split(/[\s,\-_.]+/)
		.filter(Boolean)
		.join('-');
