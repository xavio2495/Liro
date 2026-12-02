// A document sealed before names were held to the present rule still opens; what a person could not see in its names is
// made visible, in the list and in the saved names.
import { describe, expect, it } from 'vitest';
import { listingOf } from '../src/lib/download/listing.ts';
import { safeName, savedName } from '../src/lib/download/zip.ts';

const cp = (...c: number[]) => String.fromCodePoint(...c);
const header = (...names: string[]) =>
	({
		title: 't',
		message: '',
		files: names.map((name) => ({ name, size: 3n }))
	}) as never;

describe('the names of an opened document', () => {
	it('are left alone when there is nothing hidden in them', () => {
		const plain = [
			'a.txt',
			cp(0x1f468, 0x200d, 0x1f469) + '.png',
			'Shot 1' + cp(0x202f) + 'AM.png'
		];
		const l = listingOf(header(...plain));
		expect(l.files.map((f) => f.name)).toEqual(plain);
		expect(l.namesWritten).toBeUndefined();
		expect(l.namesAlike).toBeUndefined();
	});

	it('are written out where something is hidden, with a warning when two looked the same', () => {
		const l = listingOf(
			header('photo' + cp(0x202e) + 'gpj.exe', 'a.txt', 'a' + cp(0x200b) + '.txt')
		);
		expect(l.files.map((f) => f.name)).toEqual(['photo⟨U+202E⟩gpj.exe', 'a.txt', 'a⟨U+200B⟩.txt']);
		expect(l.namesWritten).toBe(true);
		expect(l.namesAlike).toBe(true);
		expect(listingOf(header('a b', 'a  b')).namesAlike).toBe(true);
	});

	it('stay savable when writing them out makes them long', () => {
		const long = 'x' + cp(0x200b).repeat(80) + '.pdf';
		const saved = savedName(long);
		expect(new TextEncoder().encode(saved).length).toBeLessThanOrEqual(255);
		expect(saved.endsWith('….pdf')).toBe(true);
		expect(saved.startsWith('x⟨U+200B⟩')).toBe(true);
		expect(() => safeName(saved)).not.toThrow();
	});
});
