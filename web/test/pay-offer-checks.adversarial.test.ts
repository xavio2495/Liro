// dev-tester's probes of the pay-offer checks: address matching, unit formatting at the boundaries, malformed input, and the
// words a buyer reads at checkout. `it.fails` marks a known gap: flip it to `it` when it is fixed.
import { describe, expect, it } from 'vitest';
import {
	arbiterNotices,
	checkoutLines,
	confirmWindowNotice,
	normalizeAccount,
	plainDuration
} from '../src/lib/pay/offerChecks.ts';

const lower = '0x52908400098527886e0f7030069857d2e4169ee7'; // EIP-55 test vector
const checksummed = '0x52908400098527886E0F7030069857D2E4169EE7';
const A = '0x' + 'aa'.repeat(20);
const B = '0x' + 'bb'.repeat(20);
const offer = (over: Record<string, unknown> = {}) => ({
	payee: A,
	arbiter: B,
	confirmWindowSeconds: 86_400,
	disputeWindowSeconds: 3 * 86_400,
	...over
});

describe('account matching', () => {
	it('a checksummed address matches the same address in lower case, either way round', () => {
		expect(normalizeAccount(checksummed)).toBe(lower);
		expect(arbiterNotices(offer({ arbiter: checksummed }), [lower]).map((n) => n.id)).toEqual([
			'arbiter-reads-free'
		]);
		expect(arbiterNotices(offer({ arbiter: lower }), [checksummed]).map((n) => n.id)).toEqual([
			'arbiter-reads-free'
		]);
		expect(
			arbiterNotices(offer({ payee: checksummed, arbiter: lower }), []).map((n) => n.id)
		).toEqual(['no-independent-arbiter']);
	});
	it('a different account never matches, even when only one nibble differs', () => {
		const other = lower.slice(0, -1) + '8';
		expect(arbiterNotices(offer({ arbiter: lower }), [other])).toEqual([]);
		expect(arbiterNotices(offer({ payee: other, arbiter: lower }), [])).toEqual([]);
	});
	it('refuses every malformed shape, not only a short one', () => {
		for (const bad of [
			'0X' + 'aa'.repeat(20), // upper-case prefix
			'aa'.repeat(20), // no prefix
			'0x' + 'aa'.repeat(19), // 39 hex digits' worth short
			'0x' + 'aa'.repeat(20) + '0', // 41 digits
			' ' + A, // padded
			A + '\n', // trailing newline (a `$` anchor would let this through)
			'0x' + 'zz'.repeat(20),
			'0x' + 'aa'.repeat(20) + 'aa'
		])
			expect(() => normalizeAccount(bad), JSON.stringify(bad)).toThrow(RangeError);
	});
	it('a malformed buyer in the list stops the whole check instead of being skipped', () => {
		expect(() => arbiterNotices(offer(), [A, 'oops'])).toThrow(RangeError);
	});
	it('a zero or empty buyer entry never matches a real arbiter, and a zero payee is not an arbiter match', () => {
		expect(arbiterNotices(offer(), ['0x' + '00'.repeat(20), ''])).toEqual([]);
		expect(arbiterNotices(offer({ payee: '0x' + '00'.repeat(20), arbiter: B }), [])).toEqual([]);
	});
	it('the same buyer listed twice gives one notice, not two', () => {
		expect(arbiterNotices(offer(), [B, B, B.toUpperCase().replace('0X', '0x')])).toHaveLength(1);
	});
	it('the wrong-checksum spelling of an address is accepted (comparison is by bytes, not by EIP-55)', () => {
		// pinned: a mixed-case string whose checksum is wrong is not rejected. Matching by bytes is what is wanted here.
		const wrong = '0x52908400098527886e0F7030069857D2E4169EE7';
		expect(normalizeAccount(wrong)).toBe(lower);
	});
});

describe('duration wording at the boundaries', () => {
	it.each([
		[1, '1 second'],
		[59, '59 seconds'],
		[60, '1 minute'],
		[61, '61 seconds'],
		[3_599, '3599 seconds'],
		[3_600, '1 hour'],
		[3_601, '3601 seconds'],
		[3_660, '1 hour 1 minute'],
		[7_200, '2 hours'],
		[86_340, '23 hours 59 minutes'], // 23h59m is not rounded up to 24 hours
		[86_399, '86399 seconds'],
		[86_400, '24 hours'],
		[86_460, '24 hours 1 minute'],
		[90_000, '25 hours'],
		[129_600, '36 hours'],
		[172_800, '2 days'],
		[172_800 + 3_600, '49 hours'],
		[172_800 + 60, '48 hours 1 minute'],
		[14 * 86_400, '14 days'],
		[60 * 86_400, '60 days']
	])('%i seconds reads %s', (s, text) => {
		expect(plainDuration(s)).toBe(text);
	});
	it('a window is never made to look longer than it is', () => {
		// the person reads the number; whatever unit is chosen, number * unit must equal the seconds
		const unit: Record<string, number> = { second: 1, minute: 60, hour: 3_600, day: 86_400 };
		for (const s of [
			1, 59, 60, 61, 3_599, 3_600, 3_660, 86_340, 86_400, 90_000, 172_800, 176_460, 5_184_000
		]) {
			const total = [...plainDuration(s).matchAll(/(\d+) (second|minute|hour|day)s?/g)].reduce(
				(a, m) => a + Number(m[1]) * (unit[m[2] as string] as number),
				0
			);
			expect(total, plainDuration(s)).toBe(s);
		}
	});
	it('throws for zero, negative, fractional, NaN, infinite and non-numbers', () => {
		for (const bad of [0, -1, -86_400, 0.5, 86_400.5, Number.NaN, Infinity, -Infinity])
			expect(() => plainDuration(bad), String(bad)).toThrow(RangeError);
		for (const bad of ['86400', null, undefined, 10n] as unknown[])
			expect(() => plainDuration(bad as number), String(bad)).toThrow(RangeError);
	});
});

describe('what the buyer reads at checkout', () => {
	it('with an arbiter and no dispute window the buyer is told nothing about how a dispute ends', () => {
		const lines = checkoutLines(offer({ disputeWindowSeconds: undefined }));
		// was ESC-UI-3: the fallback (split in half if the arbiter does not decide) is silently omitted
		expect(lines.some((l) => /half/.test(l))).toBe(true);
	});
	it('the half-price line says when the buyer gets it back', () => {
		const lines = checkoutLines(offer({ arbiter: null, disputeWindowSeconds: 30 * 86_400 }));
		// was ESC-UI-4: "A dispute returns half the price." omits that it arrives only after the dispute window
		expect(lines.join(' ')).toMatch(/30 days/);
	});
	it('a missed delivery is not described as automatic', () => {
		const first = checkoutLines(offer())[0] as string;
		// was ESC-UI-5: the contract credits the refund only when someone calls refund(), and the buyer then withdraws
		expect(first).not.toMatch(/automatic/i);
	});
	it('a seller who is the arbiter is told to the buyer at checkout too', () => {
		const lines = checkoutLines(offer({ arbiter: A }));
		// was ESC-UI-6: checkoutLines says "<seller> decides a dispute" with no word that this is the seller
		expect(lines[2] ?? '').toMatch(/seller/i);
	});
});

describe('the short-confirm-window warning for the buyer', () => {
	const MIN = 86_400;
	it('stays silent at the contract minimum and above, and speaks one second below it', () => {
		expect(confirmWindowNotice(offer({ confirmWindowSeconds: MIN }))).toEqual([]);
		expect(confirmWindowNotice(offer({ confirmWindowSeconds: MIN + 1 }))).toEqual([]);
		expect(confirmWindowNotice(offer({ confirmWindowSeconds: 14 * 86_400 }))).toEqual([]);
		const n = confirmWindowNotice(offer({ confirmWindowSeconds: MIN - 1 }));
		expect(n.map((x) => x.id)).toEqual(['short-confirm-window']);
		expect(n[0]?.severity).toBe('warn');
	});
	it('names the offer’s own window, never rounded up', () => {
		expect(confirmWindowNotice(offer({ confirmWindowSeconds: 3_600 }))[0]?.text).toMatch(
			/only 1 hour to dispute/
		);
		expect(confirmWindowNotice(offer({ confirmWindowSeconds: 86_340 }))[0]?.text).toMatch(
			/only 23 hours 59 minutes/
		);
	});
	it('malformed windows throw instead of passing quietly', () => {
		for (const bad of [0, -1, 1.5, Number.NaN, Number.NEGATIVE_INFINITY])
			expect(() => confirmWindowNotice(offer({ confirmWindowSeconds: bad })), String(bad)).toThrow(
				RangeError
			);
	});
	it('does not depend on the arbiter or the dispute window', () => {
		for (const o of [offer({ arbiter: null }), offer({ disputeWindowSeconds: undefined })])
			expect(confirmWindowNotice({ ...o, confirmWindowSeconds: 3_600 })).toHaveLength(1);
	});
	it('uses the contract package’s minimum, which is 24 hours', async () => {
		const { ESCROW_LIMITS } = await import('@liro/abi');
		expect(ESCROW_LIMITS.MIN_CONFIRM_WINDOW).toBe(86_400);
	});
});
