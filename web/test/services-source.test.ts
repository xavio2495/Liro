import { describe, expect, it } from 'vitest';
import { getDocSource } from '../src/lib/services.ts';

describe('the page-level document source', () => {
	const source = getDocSource();

	it('exposes every optional capability of the real source, so the page cannot lose one by wrapping', () => {
		for (const k of [
			'lookup',
			'unlock',
			'fetchFiles',
			'fetchOne',
			'previews',
			'release',
			'canFetchOne'
		] as const)
			expect(typeof source[k], k).toBe('function');
	});

	it('serves no per-file save for the canned demo documents, and no previews', async () => {
		expect(source.canFetchOne?.('demo-ok')).toBe(false);
		expect(source.canFetchOne?.('ab'.repeat(32))).toBe(true);
		expect((await source.previews?.('demo-ok', '#k=x'))?.size).toBe(0);
		await expect(source.fetchOne?.('demo-ok', '', 0, {})).rejects.toThrow();
		expect(() => source.release?.('demo-ok')).not.toThrow();
	});
});
