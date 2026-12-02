import { describe, expect, it } from 'vitest';
import { ZipStream } from '../src/lib/download/zipStream.ts';
import { archiveName, safeName } from '../src/lib/download/zip.ts';

// File names come from the sender's signed list. The archive is extracted by someone else's tool, on any file system: a name
// must not climb out of the folder, and two names must not become one file there.
const sink = () => {
	const parts: Uint8Array[] = [];
	return { write: async (b: Uint8Array) => void parts.push(b.slice()), parts };
};

describe('names that must be refused', () => {
	it.each([
		['a parent directory', '..'],
		['a path with a parent', '../x'],
		['a rooted path', '/etc/passwd'],
		['a Windows path', 'C:\\Windows\\x'],
		['a backslash', 'a\\b'],
		['a NUL', 'a\0b'],
		['a control character', 'a\x07b'],
		['an empty name', ''],
		['a dot', '.']
	])('%s', (_n, name) => {
		expect(() => safeName(name)).toThrow();
	});
});

describe('names that would collide or misbehave when extracted elsewhere are renamed, never overwritten', () => {
	it('two names that differ only by case, or by Unicode form, become two entries', async () => {
		const s = sink();
		const z = new ZipStream(s.write);
		for (const n of ['Report.pdf', 'report.PDF', 'REPORT.pdf', 'e\u0301.txt', '\u00e9.txt']) {
			await z.begin(n, 1);
			await z.data(new Uint8Array(1));
			await z.end();
		}
		await z.finish();
		const all = Buffer.concat(s.parts);
		for (const n of ['Report.pdf', 'report (2).PDF', 'REPORT (3).pdf']) {
			expect(all.indexOf(Buffer.from(n)), n).toBeGreaterThanOrEqual(0);
		}
		// the two spellings of e-acute are one name after NFC: the second gets a suffix
		expect(all.indexOf(Buffer.from('\u00e9 (2).txt'))).toBeGreaterThanOrEqual(0);
	});

	it('Windows reserved names, trailing dots and spaces and forbidden characters are adjusted', () => {
		const taken = new Set<string>();
		expect(archiveName('CON', taken)).toBe('_CON');
		expect(archiveName('nul.txt', taken)).toBe('_nul.txt');
		expect(archiveName('AUX.log', taken)).toBe('_AUX.log');
		expect(archiveName('a.', taken)).toBe('a_');
		expect(archiveName('b ', taken)).toBe('b_');
		expect(archiveName('c<d>:e"f|g?h*.txt', taken)).toBe('c_d__e_f_g_h_.txt');
	});

	it('a rename never lands on a name that is already taken', () => {
		const taken = new Set<string>();
		expect(archiveName('a_', taken)).toBe('a_');
		expect(archiveName('a.', taken)).toBe('a_ (2)'); // "a." becomes "a_", which is taken
		expect(archiveName('A_', taken)).toBe('A_ (3)');
	});
});

describe('misuse of the writer', () => {
	it('more bytes than announced, fewer bytes than announced and a second entry before the first ended are errors', async () => {
		const z = new ZipStream(sink().write);
		await z.begin('a', 2);
		await expect(z.data(new Uint8Array(3))).rejects.toThrow();
		const z2 = new ZipStream(sink().write);
		await z2.begin('a', 2);
		await z2.data(new Uint8Array(1));
		await expect(z2.end()).rejects.toThrow();
		await expect(z2.begin('b', 1)).rejects.toThrow();
	});
	it('nothing can be added after the archive is finished, and finishing twice writes nothing more', async () => {
		const s = sink();
		const z = new ZipStream(s.write);
		await z.begin('a', 1);
		await z.data(new Uint8Array(1));
		await z.end();
		await z.finish();
		const n = s.parts.length;
		await z.finish();
		expect(s.parts.length).toBe(n);
		await expect(z.begin('b', 1)).rejects.toThrow();
	});
	it('a failing sink fails the write instead of being swallowed', async () => {
		const z = new ZipStream(async () => {
			throw new Error('disk full');
		});
		await expect(z.begin('a', 1)).rejects.toThrow('disk full');
	});
});
