import { describe, expect, it } from 'vitest';
import { crc32, makeZip, safeName } from '../src/lib/download/zip.ts';

const te = new TextEncoder();

/** Reads the archive back through its central directory, like any unzip tool. */
function read(zip: Uint8Array) {
	const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
	const eocd = zip.length - 22;
	expect(dv.getUint32(eocd, true)).toBe(0x06054b50);
	const count = dv.getUint16(eocd + 10, true);
	let p = dv.getUint32(eocd + 16, true);
	const out: Array<{ name: string; data: Uint8Array; crc: number }> = [];
	for (let i = 0; i < count; i++) {
		expect(dv.getUint32(p, true)).toBe(0x02014b50);
		const crc = dv.getUint32(p + 16, true);
		const size = dv.getUint32(p + 24, true);
		const nameLen = dv.getUint16(p + 28, true);
		const lho = dv.getUint32(p + 42, true);
		const name = new TextDecoder().decode(zip.subarray(p + 46, p + 46 + nameLen));
		const lnLen = dv.getUint16(lho + 26, true);
		const start = lho + 30 + lnLen;
		out.push({ name, data: zip.slice(start, start + size), crc });
		p += 46 + nameLen;
	}
	return out;
}

describe('zip', () => {
	it('crc32 matches the standard check value', () => {
		expect(crc32(te.encode('123456789'))).toBe(0xcbf43926);
		expect(crc32(new Uint8Array(0))).toBe(0);
	});

	it('round-trips several files with their names, bytes and checksums', () => {
		const files = [
			{ name: 'report.pdf', data: te.encode('%PDF demo') },
			{ name: 'photos/ünï.png'.replace('/', '_'), data: new Uint8Array([0, 1, 2, 255]) },
			{ name: 'empty.txt', data: new Uint8Array(0) }
		];
		const back = read(makeZip(files));
		expect(back.map((f) => f.name)).toEqual(files.map((f) => f.name));
		back.forEach((f, i) => {
			expect(f.data).toEqual((files[i] as { data: Uint8Array }).data);
			expect(f.crc).toBe(crc32(f.data));
		});
	});

	it('refuses names that climb out of the folder, contain separators or control characters, or repeat', () => {
		for (const bad of ['../x', 'a/b', 'a\\b', '..', '.', '', 'x\u0000y', 'x\ny']) {
			expect(() => safeName(bad), JSON.stringify(bad)).toThrow(/unsafe/);
		}
		expect(() =>
			makeZip([
				{ name: 'a', data: new Uint8Array(1) },
				{ name: 'a', data: new Uint8Array(1) }
			])
		).toThrow(/duplicate/);
	});
});
