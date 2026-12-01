import { describe, expect, it } from 'vitest';
import {
	generatePassphrase,
	isPassphrase,
	MIN_PASSWORD_BITS,
	normalisePassphrase,
	PASSPHRASE_BITS,
	PASSPHRASE_WORDS,
	passphraseBits
} from '../src/lib/send/passphrase.ts';
import { WORDLIST } from '../src/lib/send/wordlist.ts';

describe('the word list', () => {
	it('has 2,048 unique lower-case words, unique in their first four letters', () => {
		expect(WORDLIST).toHaveLength(2048);
		expect(new Set(WORDLIST).size).toBe(2048);
		expect(WORDLIST.every((w) => /^[a-z]{3,8}$/.test(w))).toBe(true);
		expect(new Set(WORDLIST.map((w) => w.slice(0, 4))).size).toBe(2048);
	});
	it('is the BIP-39 list (known first, middle and last words)', () => {
		expect([WORDLIST[0], WORDLIST[1023], WORDLIST[2047]]).toEqual(['abandon', 'lend', 'zoo']);
	});
});

describe('generatePassphrase', () => {
	it('is 7 words, 77 bits, above the 70-bit floor', () => {
		expect(PASSPHRASE_WORDS).toBe(7);
		expect(PASSPHRASE_BITS).toBe(77);
		expect(PASSPHRASE_BITS).toBeGreaterThanOrEqual(MIN_PASSWORD_BITS);
		const p = generatePassphrase();
		expect(p.split('-')).toHaveLength(7);
		expect(isPassphrase(p)).toBe(true);
	});
	it('refuses anything under the entropy floor', () => {
		expect(() => generatePassphrase(6)).toThrow(/at least 7 words/);
		expect(passphraseBits(6)).toBe(66);
	});
	it('every index is reachable and the draw is uniform over a fixed random source', () => {
		// feed every 16-bit value once: each word must appear exactly 65536/2048 = 32 times (no modulo bias)
		const counts = new Map<string, number>();
		const all = new Uint16Array(65536).map((_, i) => i);
		for (const v of all) {
			const w = generatePassphrase(7, () => new Uint16Array(7).fill(v)).split('-')[0] as string;
			counts.set(w, (counts.get(w) ?? 0) + 1);
		}
		expect(counts.size).toBe(2048);
		expect(new Set(counts.values())).toEqual(new Set([32]));
	});
	it('two real draws differ', () => {
		expect(generatePassphrase()).not.toBe(generatePassphrase());
	});
});

describe('the password field accepts what people actually type', () => {
	it('spaces, commas, capitals and extra dashes are normalised', () => {
		const p = generatePassphrase();
		expect(normalisePassphrase(p.split('-').join(' '))).toBe(p);
		expect(normalisePassphrase(` ${p.toUpperCase()} `)).toBe(p);
		expect(normalisePassphrase(p.split('-').join(', '))).toBe(p);
	});
	it('rejects a wrong word count or a word outside the list', () => {
		expect(isPassphrase('abandon-ability')).toBe(false);
		expect(isPassphrase(`${'abandon-'.repeat(6)}notaword`)).toBe(false);
	});
});
