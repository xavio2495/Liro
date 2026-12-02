import { describe, expect, it } from 'vitest';
import { ZipStream } from '../src/lib/download/zipStream.ts';
import { safeName } from '../src/lib/download/zip.ts';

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

describe('names that collide on a case-insensitive or Windows file system', () => {
	// KNOWN GAP (ZIP-1): the archive is created, and extracting it on macOS or Windows silently overwrites one file with the other.
	it.fails('two names that differ only by case are refused', async () => {
		const z = new ZipStream(sink().write);
		await z.begin('Report.pdf', 1);
		await z.data(new Uint8Array(1));
		await z.end();
		await expect(z.begin('report.PDF', 1)).rejects.toThrow();
	});
	it.fails('a Windows reserved name or a name ending in a dot or a space is refused or renamed', () => {
		for (const n of ['CON', 'nul.txt', 'a.', 'a ', 'AUX.log']) expect(() => safeName(n)).toThrow();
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
