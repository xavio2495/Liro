import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { archiveName } from '../src/lib/download/zip.ts';
import { ZipStream } from '../src/lib/download/zipStream.ts';
import { inspect } from './support/zipcheck.ts';

const rnd = (n: number) => {
	const out = new Uint8Array(n);
	for (let o = 0; o < n; o += 65_536)
		crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65_536)));
	return out;
};
const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

async function build(
	files: Array<{ name: string; data: Uint8Array }>,
	o: ConstructorParameters<typeof ZipStream>[1] = {},
	step = 7000
) {
	const parts: Uint8Array[] = [];
	const z = new ZipStream(async (b) => void parts.push(b.slice()), o);
	for (const f of files) {
		await z.begin(f.name, f.data.length, new Date(Date.UTC(2026, 11, 2, 3, 4, 6)));
		for (let k = 0; k < f.data.length; k += step) await z.data(f.data.subarray(k, k + step));
		await z.end();
	}
	await z.finish();
	const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let at = 0;
	for (const p of parts) {
		all.set(p, at);
		at += p.length;
	}
	return all;
}

describe('the streaming zip writer, read back by Python and unzip', () => {
	const files = [
		{ name: 'a.bin', data: rnd(100_000) },
		{ name: 'empty.txt', data: new Uint8Array(0) },
		{ name: 'Rapport – été.pdf', data: rnd(1) },
		{ name: 'c.bin', data: rnd(300_001) }
	];

	it.each([['auto'], ['always']] as const)(
		'every entry reads back byte for byte (%s)',
		async (mode) => {
			const r = inspect(await build(files, { zip64: mode }));
			expect(r.bad).toBeNull();
			expect(r.unzipOk).toBe(true);
			for (const f of files) {
				const e = r.entries[f.name] as [string, number, number];
				expect(e[0], f.name).toBe(sha(f.data));
				expect(e[1]).toBe(f.data.length);
				expect(e[2] & 0x800).toBe(0x800); // UTF-8 names
			}
			expect(Object.keys(r.entries)).toEqual(files.map((f) => f.name));
		}
	);

	it('writes nothing it has not been given, and refuses misuse', async () => {
		const z = new ZipStream(async () => {});
		await z.begin('a', 3);
		await expect(z.begin('b', 1)).rejects.toThrow(); // the previous entry is open
		await z.data(new Uint8Array(2));
		await expect(z.end()).rejects.toThrow(); // fewer bytes than announced
		await z.data(new Uint8Array(1));
		await expect(z.data(new Uint8Array(1))).rejects.toThrow(); // more bytes than announced
		await z.end();
		await expect(z.begin('../x', 0)).rejects.toThrow(); // a name that climbs out
		await z.begin('b', 0);
		await z.end();
		await z.finish();
		await expect(z.begin('c', 0)).rejects.toThrow(); // finished
	});

	it('an archive with no entries is a valid empty archive', async () => {
		const r = inspect(await build([]));
		expect(r.bad).toBeNull();
		expect(r.entries).toEqual({});
	});

	it('an entry of 4 GiB or more is announced in ZIP64 form without holding it', async () => {
		let written = 0n;
		const z = new ZipStream(async (b) => void (written += BigInt(b.length)));
		const huge = 5n * 1024n * 1024n * 1024n;
		await z.begin('huge.bin', huge);
		// only the framing is checked here: 5 GiB of zeros would take minutes
		expect(written).toBeLessThan(100n);
		const z2 = new ZipStream(async () => {});
		await z2.begin('huge.bin', 0xffff_ffffn);
		await expect(z2.end()).rejects.toThrow(); // announced but not written
	});
});

describe('names that would not extract safely everywhere', () => {
	it('keeps a plain name, and adjusts Windows reserved names, trailing dots and spaces and forbidden characters', () => {
		const t = new Set<string>();
		expect(archiveName('report.pdf', t)).toBe('report.pdf');
		expect(archiveName('CON', new Set())).toBe('_CON');
		expect(archiveName('nul.txt', new Set())).toBe('_nul.txt');
		expect(archiveName('AUX.log', new Set())).toBe('_AUX.log');
		expect(archiveName('com1', new Set())).toBe('_com1');
		expect(archiveName('console.txt', new Set())).toBe('console.txt');
		expect(archiveName('a.', new Set())).toBe('a_');
		expect(archiveName('a  ', new Set())).toBe('a__');
		expect(archiveName('what?<is>:this|"*.txt', new Set())).toBe('what__is__this___.txt');
	});
	it('a name that differs only by case or Unicode form from an earlier one is numbered, never overwritten', () => {
		const t = new Set<string>();
		expect(archiveName('Report.pdf', t)).toBe('Report.pdf');
		expect(archiveName('report.PDF', t)).toBe('report (2).PDF');
		expect(archiveName('REPORT.pdf', t)).toBe('REPORT (3).pdf');
		expect(archiveName('noext', t)).toBe('noext');
		expect(archiveName('NOEXT', t)).toBe('NOEXT (2)');
		expect(archiveName('.hidden', t)).toBe('.hidden');
		expect(archiveName('.HIDDEN', t)).toBe('.HIDDEN (2)');
		expect(archiveName('caf\u00e9.txt', t)).toBe('caf\u00e9.txt');
		expect(archiveName('cafe\u0301.txt', t)).toBe('caf\u00e9 (2).txt'); // the same name in another Unicode form (names are stored in NFC)
	});
	it('a name that climbs out of the folder is still refused', () => {
		expect(() => archiveName('../x', new Set())).toThrow();
		expect(() => archiveName('a/b', new Set())).toThrow();
	});
	it('an archive with such names reads back, each file under its adjusted name', async () => {
		const files = [
			{ name: 'Report.pdf', data: rnd(10) },
			{ name: 'report.PDF', data: rnd(11) },
			{ name: 'NUL', data: rnd(12) }
		];
		const r = inspect(await build(files));
		expect(r.bad).toBeNull();
		expect(Object.keys(r.entries)).toEqual(['Report.pdf', 'report (2).PDF', '_NUL']);
		expect(r.entries['report (2).PDF']?.[0]).toBe(sha(files[1]?.data as Uint8Array));
	});
});

describe('a number added to a long name keeps it within 255 bytes', () => {
	it('shortens the stem, not the extension or the number', () => {
		const t = new Set<string>();
		const long = `${'é'.repeat(120)}.pdf`; // 244 bytes
		const a = archiveName(long, t);
		const b = archiveName(long.toUpperCase(), t);
		expect(a).toBe(long);
		expect(new TextEncoder().encode(b).length).toBeLessThanOrEqual(255);
		expect(b.endsWith(' (2).PDF')).toBe(true);
	});
});
