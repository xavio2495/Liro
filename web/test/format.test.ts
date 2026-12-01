import { describe, expect, it } from 'vitest';
import { fmtDate, fmtDateTime, fmtSize, shortAddress } from '../src/lib/format.ts';

describe('format', () => {
	it('dates are UTC and readable', () => {
		expect(fmtDate(Date.UTC(2026, 11, 3, 14, 2) / 1000)).toBe('3 Dec 2026');
		expect(fmtDateTime(Date.UTC(2026, 11, 3, 14, 2) / 1000)).toBe('3 Dec 2026, 14:02 UTC');
		expect(fmtDateTime(Date.UTC(2027, 0, 9, 4, 5) / 1000)).toBe('9 Jan 2027, 04:05 UTC');
	});
	it('sizes use KB, MB and GB with one decimal above KB', () => {
		expect(fmtSize(10)).toBe('1 KB');
		expect(fmtSize(2_400_000)).toBe('2.3 MB');
		expect(fmtSize(5 * 1024 ** 3)).toBe('5.0 GB');
	});
	it('short addresses keep the start and the end', () => {
		expect(shortAddress('qor1abcdefghijklmnopqrstuvwxyz0123456789wxyz')).toBe('qor1abcde…wxyz');
		expect(shortAddress('qor1short')).toBe('qor1short');
	});
});
