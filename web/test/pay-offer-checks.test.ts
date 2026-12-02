import { describe, expect, it } from 'vitest';
import {
	arbiterNotices,
	confirmWindowNotice,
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
	it('with no arbiter, tells the buyer a dispute returns half the price, and when', () => {
		for (const arbiter of [null, ZERO]) {
			const lines = checkoutLines(offer({ arbiter, disputeWindowSeconds: 30 * 86_400 }));
			expect(lines[2]).toBe(COPY.halfPrice('30 days'));
			expect(lines[2]).toMatch(/half the price, but only after 30 days.*you withdraw your half/);
		}
		// the window unknown: still says there is a wait, never silent
		expect(checkoutLines(offer({ arbiter: null, disputeWindowSeconds: undefined }))[2]).toMatch(
			/half the price, but only after a waiting period/
		);
	});
	it('with an arbiter, names them and says what happens if they do not decide', () => {
		const lines = checkoutLines(offer());
		expect(lines.some((l) => l.includes('A dispute returns half'))).toBe(false);
		expect(lines[2]).toBe(
			'0xbbbb…bbbb decides a dispute. If they do not decide within 3 days, the price is split in half and you withdraw your half.'
		);
		// no window known: the fallback is still stated
		expect(checkoutLines(offer({ disputeWindowSeconds: undefined }))[2]).toMatch(
			/If they do not decide in time, the price is split in half/
		);
	});
	it('says when the arbiter is the seller', () => {
		expect(checkoutLines(offer({ arbiter: A }))[2]).toMatch(
			/^0xaaaa…aaaa \(the seller\) decides a dispute/
		);
		expect(checkoutLines(offer())[2]).not.toMatch(/the seller\)/);
	});
	it('does not call a missed-delivery refund automatic: anyone triggers it, then the buyer withdraws', () => {
		const first = checkoutLines(offer())[0] as string;
		expect(first).toBe(COPY.notDelivered);
		expect(first).not.toMatch(/automatic/i);
		expect(first).toMatch(/without the seller's permission/);
		expect(first).toMatch(/anyone can trigger the refund, and then you withdraw it/);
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

describe('a confirm window shorter than the contract allows', () => {
	it("warns the buyer, with the offer's own window in words", () => {
		const n = confirmWindowNotice(offer({ confirmWindowSeconds: 3_600 }));
		expect(n.map((x) => x.id)).toEqual(['short-confirm-window']);
		expect(n[0]?.text).toMatch(/only 1 hour to dispute/);
	});
	it('says nothing at or above the minimum of 24 hours', () => {
		expect(confirmWindowNotice(offer({ confirmWindowSeconds: 86_400 }))).toEqual([]);
		expect(confirmWindowNotice(offer({ confirmWindowSeconds: 7 * 86_400 }))).toEqual([]);
		expect(confirmWindowNotice(offer({ confirmWindowSeconds: 86_399 }))).toHaveLength(1);
	});
});
