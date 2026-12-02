// What a seller and a buyer must be told about a paid offer, as pure functions over the offer's own terms (LiroEscrow
// SPEC-PAYMENT §3). Nothing here reads a chain or a screen: the windows come from the offer, never from a constant, because
// the contract's minimums change. Everything the person sees is in COPY.

import { ESCROW_LIMITS } from '@liro/abi';

export const COPY = {
	arbiterReadsFree:
		'The arbiter can read for free. They have also bought this offer, so if they open a dispute on their own order they can resolve it fully back to themselves. Name a different arbiter.',
	arbiterReadsFreeForBuyers:
		'The arbiter of this offer is not independent: they have also bought it, so they can read for free and can rule in their own favour on their own order. Think about that before you pay.',
	noIndependentArbiter:
		'There is no independent arbiter. The arbiter of this offer is the seller, so a dispute is decided by the person who was paid.',
	shortConfirmWindow: (window: string) =>
		`This offer gives you only ${window} to dispute after delivery. If you are away that long, the seller can take the payment without you opening anything. Do not pay it for yourself unless you will check in time.`,
	halfPrice: (waiting: string | null) =>
		waiting
			? `A dispute returns half the price, but only after ${waiting}: then anyone can settle it and you withdraw your half.`
			: 'A dispute returns half the price, but only after a waiting period: then anyone can settle it and you withdraw your half.',
	arbiterDecides: (who: string, waiting: string | null) =>
		waiting
			? `${who} decides a dispute. If they do not decide within ${waiting}, the price is split in half and you withdraw your half.`
			: `${who} decides a dispute. If they do not decide in time, the price is split in half and you withdraw your half.`,
	confirmWindow: (window: string) =>
		`You have ${window} after delivery to dispute. After that the seller can take the payment.`,
	notDelivered:
		"If the seller does not deliver in time, you can get your money back without the seller's permission: anyone can trigger the refund, and then you withdraw it."
} as const;

export type Severity = 'warn' | 'note';
export interface Notice {
	id: 'arbiter-reads-free' | 'no-independent-arbiter' | 'short-confirm-window';
	severity: Severity;
	text: string;
}

const ZERO = '0x0000000000000000000000000000000000000000';
const ADDR = /^0x[0-9a-fA-F]{40}$/;

/** A 20-byte account as lower-case 0x hex, or null for the zero address (no arbiter). Anything malformed is an error, never a guess. */
export function normalizeAccount(a: string | null | undefined): string | null {
	if (a === null || a === undefined || a === '') return null;
	if (!ADDR.test(a)) throw new RangeError('not a 20-byte account address');
	const l = a.toLowerCase();
	return l === ZERO ? null : l;
}

export interface OfferTerms {
	/** who is paid (the seller) */
	payee: string;
	/** the named arbiter; the zero address or null means none */
	arbiter: string | null;
	/** seconds the buyer has after delivery to confirm or dispute */
	confirmWindowSeconds: number;
	/** seconds after a dispute during which the arbiter may resolve, then anyone may split in half */
	disputeWindowSeconds?: number;
}

/**
 * Notices for the seller (and any reader of the offer). `buyers` are the accounts that paid for this offer or were sealed in
 * for it: an arbiter among them reads for free and can rule for themselves.
 */
export function arbiterNotices(
	offer: OfferTerms,
	buyers: readonly string[],
	/** who is reading: the seller is told to change the arbiter, anyone else what it means for them */
	reader: 'seller' | 'buyer' = 'seller'
): Notice[] {
	const arbiter = normalizeAccount(offer.arbiter);
	if (!arbiter) return [];
	const out: Notice[] = [];
	if (arbiter === normalizeAccount(offer.payee))
		out.push({ id: 'no-independent-arbiter', severity: 'warn', text: COPY.noIndependentArbiter });
	if (buyers.some((b) => normalizeAccount(b) === arbiter))
		out.push({
			id: 'arbiter-reads-free',
			severity: 'warn',
			text: reader === 'seller' ? COPY.arbiterReadsFree : COPY.arbiterReadsFreeForBuyers
		});
	return out;
}

/**
 * A warning for the BUYER when the offer's confirm window is shorter than the contract's own minimum (a listing, an older
 * contract or a lying page: the window the chain holds is what counts, so this reads the offer's own number).
 */
export function confirmWindowNotice(offer: OfferTerms): Notice[] {
	if (offer.confirmWindowSeconds >= ESCROW_LIMITS.MIN_CONFIRM_WINDOW) return [];
	return [
		{
			id: 'short-confirm-window',
			severity: 'warn',
			text: COPY.shortConfirmWindow(plainDuration(offer.confirmWindowSeconds))
		}
	];
}

/** "24 hours", "1 hour", "3 days", "45 minutes": the window in the unit a person thinks in. Never rounds a window up. */
export function plainDuration(seconds: number): string {
	if (!Number.isInteger(seconds) || seconds <= 0)
		throw new RangeError('a window must be a positive whole number of seconds');
	const unit = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;
	if (seconds % 86_400 === 0 && seconds >= 2 * 86_400) return unit(seconds / 86_400, 'day');
	if (seconds % 3_600 === 0) return unit(seconds / 3_600, 'hour');
	if (seconds < 3_600 && seconds % 60 === 0) return unit(seconds / 60, 'minute');
	if (seconds % 60 === 0)
		return `${unit(Math.floor(seconds / 3_600), 'hour')} ${unit((seconds % 3_600) / 60, 'minute')}`;
	return unit(seconds, 'second');
}

const shortAccount = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;

/** The lines shown on checkout, in order. The first two are always shown. */
export function checkoutLines(offer: OfferTerms): string[] {
	const lines = [COPY.notDelivered, COPY.confirmWindow(plainDuration(offer.confirmWindowSeconds))];
	const arbiter = normalizeAccount(offer.arbiter);
	const waiting =
		offer.disputeWindowSeconds === undefined ? null : plainDuration(offer.disputeWindowSeconds);
	if (!arbiter) lines.push(COPY.halfPrice(waiting));
	else {
		const seller = arbiter === normalizeAccount(offer.payee);
		lines.push(
			COPY.arbiterDecides(`${shortAccount(arbiter)}${seller ? ' (the seller)' : ''}`, waiting)
		);
	}
	return lines;
}
