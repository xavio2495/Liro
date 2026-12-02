import { describe, expect, it } from 'vitest';
import { makePreview, type Platform } from '../src/lib/thumbs/make.ts';

const img = (w: number, h: number) => ({
	width: w,
	height: h,
	close: () => void closed.push(1),
	handle: {}
});
const closed: number[] = [];
const blob = (n = 100) => new Blob([new Uint8Array(n)]);

function platform(
	over: Partial<Platform> & { sizes?: Record<string, number>; mimeOverride?: string } = {}
) {
	const calls: Array<{ w: number; h: number; mime: string; q: number }> = [];
	const p: Platform = {
		decode: over.decode ?? (async () => img(2000, 1000)),
		render:
			over.render ??
			(async (_i, w, h, mime, q) => {
				calls.push({ w, h, mime, q });
				const n = over.sizes?.[`${mime}@${q}`] ?? 5000;
				return { bytes: new Uint8Array(n).fill(7), mime: over.mimeOverride ?? mime };
			})
	};
	return { p, calls };
}

describe('making a preview of an image', () => {
	it('scales to 512 on the longer side, keeps the ratio, and prefers WebP', async () => {
		const { p, calls } = platform();
		const t = await makePreview(blob(), 'image/jpeg', p);
		expect(t).toMatchObject({ format: 1, width: 512, height: 256 });
		expect(calls[0]).toMatchObject({ w: 512, h: 256, mime: 'image/webp', q: 0.8 });
		expect(closed.length).toBeGreaterThan(0); // the decoded image is released
	});

	it('never enlarges a small image, and a tall one is scaled by its height', async () => {
		expect(
			await makePreview(blob(), 'image/png', platform({ decode: async () => img(100, 50) }).p)
		).toMatchObject({ width: 100, height: 50 });
		expect(
			await makePreview(blob(), 'image/png', platform({ decode: async () => img(1000, 4000) }).p)
		).toMatchObject({ width: 128, height: 512 });
		expect(
			await makePreview(blob(), 'image/png', platform({ decode: async () => img(4000, 1) }).p)
		).toMatchObject({ width: 512, height: 1 });
	});

	it('lowers the quality, then tries JPEG, then PNG, until it fits the biggest class', async () => {
		const huge = 300_000;
		const { p, calls } = platform({
			sizes: { 'image/webp@0.8': huge, 'image/webp@0.65': huge, 'image/webp@0.5': 200_000 }
		});
		const t = await makePreview(blob(), 'image/jpeg', p);
		expect(t?.format).toBe(1);
		expect(t?.bytes.length).toBe(200_000);
		expect(calls.map((c) => `${c.mime}@${c.q}`)).toEqual([
			'image/webp@0.8',
			'image/webp@0.65',
			'image/webp@0.5'
		]);

		const everyWebp = Object.fromEntries(
			[0.8, 0.65, 0.5, 0.35].map((q) => [`image/webp@${q}`, huge])
		);
		const t2 = await makePreview(blob(), 'image/jpeg', platform({ sizes: everyWebp }).p);
		expect(t2?.format).toBe(2); // JPEG fits
		const none = Object.fromEntries(
			['image/webp', 'image/jpeg'].flatMap((m) =>
				[0.8, 0.65, 0.5, 0.35].map((q) => [`${m}@${q}`, huge])
			)
		);
		expect(
			await makePreview(
				blob(),
				'image/jpeg',
				platform({ sizes: { ...none, 'image/png@1': huge } }).p
			)
		).toBeNull();
	});

	it('takes the type the browser really produced when it differs from the one asked for', async () => {
		const t = await makePreview(blob(), 'image/png', platform({ mimeOverride: 'image/png' }).p);
		expect(t?.format).toBe(3);
		expect(
			await makePreview(blob(), 'image/png', platform({ mimeOverride: 'image/tiff' }).p)
		).toBeNull();
	});

	it('does nothing for what it should not decode: other types, SVG, empty files, huge files, huge images, decoder errors', async () => {
		const { p, calls } = platform();
		for (const type of ['application/pdf', 'image/svg+xml', 'text/plain', ''])
			expect(await makePreview(blob(), type, p)).toBeNull();
		expect(await makePreview(new Blob([]), 'image/png', p)).toBeNull();
		expect(calls).toEqual([]);
		expect(
			await makePreview(
				blob(),
				'image/png',
				platform({ decode: async () => img(20_000, 20_000) }).p
			)
		).toBeNull();
		expect(
			await makePreview(
				blob(),
				'image/png',
				platform({
					decode: async () => {
						throw new Error('bad image');
					}
				}).p
			)
		).toBeNull();
		expect(
			await makePreview(blob(), 'image/png', platform({ render: async () => null }).p)
		).toBeNull();
		const big = { size: 65 * 1024 * 1024 } as unknown as Blob;
		expect(await makePreview(big, 'image/png', p)).toBeNull();
	});
});
