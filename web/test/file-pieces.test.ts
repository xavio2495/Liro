import { describe, expect, it } from 'vitest';
import { filePieces } from '../src/lib/send/filePieces.ts';

describe('a file read in pieces', () => {
	it('yields every byte once, in order, in pieces no larger than asked, and nothing for an empty file', async () => {
		const data = crypto.getRandomValues(new Uint8Array(10_007));
		const sizes: number[] = [];
		const out: number[] = [];
		for await (const p of filePieces(new Blob([data]), 4000)()) {
			sizes.push(p.length);
			out.push(...p);
		}
		expect(sizes).toEqual([4000, 4000, 2007]);
		expect(out).toEqual(Array.from(data));
		const none: Uint8Array[] = [];
		for await (const p of filePieces(new Blob([]))()) none.push(p);
		expect(none).toEqual([]);
	});
	it('can be read twice (the engine hashes, then seals)', async () => {
		const f = filePieces(new Blob([new Uint8Array(100).fill(7)]), 64);
		let n = 0;
		for (let k = 0; k < 2; k++) for await (const p of f()) n += p.length;
		expect(n).toBe(200);
	});
});
