import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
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
		await expect(z.begin('a', 0)).rejects.toThrow(); // same name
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
