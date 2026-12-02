import { describe, expect, it } from 'vitest';
import {
	arbiterNotices,
	checkoutLines,
	COPY,
	normalizeAccount,
	plainDuration
} from '../src/lib/pay/offerChecks.ts';

const A = '0x' + 'aa'.repeat(20);
const B = '0x' + 'bb'.repeat(20);
const C = '0x' + 'cc'.repeat(20);
const ZERO = '0x' + '00'.repeat(20);
const offer = (over: Record<string, unknown> = {}) => ({
	payee: A,
	arbiter: B,
	confirmWindowSeconds: 86_400,
	disputeWindowSeconds: 3 * 86_400,
	...over
});

describe('the arbiter who can read for free', () => {
	it('warns the seller when the arbiter is also a buyer, whatever the letter case', () => {
		const n = arbiterNotices(offer(), [C, B.toUpperCase().replace('0X', '0x')]);
		expect(n.map((x) => x.id)).toEqual(['arbiter-reads-free']);
		expect(n[0]?.text).toBe(COPY.arbiterReadsFree);
		expect(n[0]?.text).toMatch(/can read for free/);
	});
	it('says nothing when the arbiter is not a buyer, or there is no arbiter', () => {
		expect(arbiterNotices(offer(), [C])).toEqual([]);
		expect(arbiterNotices(offer({ arbiter: null }), [A, B, C])).toEqual([]);
		expect(arbiterNotices(offer({ arbiter: ZERO }), [ZERO])).toEqual([]);
	});
	it('says there is no independent arbiter when the seller is the arbiter', () => {
		const n = arbiterNotices(offer({ arbiter: A }), []);
		expect(n.map((x) => x.id)).toEqual(['no-independent-arbiter']);
		// both can hold at once
		expect(arbiterNotices(offer({ arbiter: A }), [A]).map((x) => x.id)).toEqual([
			'no-independent-arbiter',
			'arbiter-reads-free'
		]);
	});
	it('refuses a malformed account instead of guessing', () => {
		expect(() => arbiterNotices(offer({ arbiter: '0x1234' }), [])).toThrow(RangeError);
		expect(() => arbiterNotices(offer(), ['not an address'])).toThrow(RangeError);
		expect(normalizeAccount(ZERO)).toBeNull();
		expect(normalizeAccount('')).toBeNull();
	});
});

describe('what checkout says about the windows', () => {
	it('reads the confirm window from the offer, in the unit a person uses', () => {
		expect(checkoutLines(offer({ confirmWindowSeconds: 86_400 }))[1]).toBe(
			'You have 24 hours after delivery to dispute. After that the seller can take the payment.'
		);
		expect(checkoutLines(offer({ confirmWindowSeconds: 3_600 }))[1]).toMatch(
			/You have 1 hour after/
		);
		expect(checkoutLines(offer({ confirmWindowSeconds: 7 * 86_400 }))[1]).toMatch(/7 days/);
		expect(checkoutLines(offer({ confirmWindowSeconds: 172_800 }))[1]).toMatch(/2 days/);
		// 36 hours is not rounded to 2 days
		expect(checkoutLines(offer({ confirmWindowSeconds: 36 * 3_600 }))[1]).toMatch(/36 hours/);
	});
	it('with no arbiter, tells the buyer a dispute returns half the price', () => {
		for (const arbiter of [null, ZERO]) {
			const lines = checkoutLines(offer({ arbiter }));
			expect(lines).toContain('A dispute returns half the price.');
		}
	});
	it('with an arbiter, names them and says what happens if they do not decide', () => {
		const lines = checkoutLines(offer());
		expect(lines).not.toContain(COPY.halfPrice);
		expect(lines[2]).toBe(
			'0xbbbb…bbbb decides a dispute. If they do not decide within 3 days, the price is split in half.'
		);
	});
	it('always says a missed delivery refunds automatically', () => {
		expect(checkoutLines(offer())[0]).toBe(COPY.notDelivered);
	});
	it('refuses a window that is not a positive whole number of seconds', () => {
		for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])
			expect(() => checkoutLines(offer({ confirmWindowSeconds: bad }))).toThrow(RangeError);
	});
	it('formats durations without rounding them up', () => {
		expect(plainDuration(45 * 60)).toBe('45 minutes');
		expect(plainDuration(90 * 60)).toBe('1 hour 30 minutes');
		expect(plainDuration(61)).toBe('61 seconds');
		expect(plainDuration(86_400)).toBe('24 hours');
	});
});
