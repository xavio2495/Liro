// What the paid-access pages show, from the escrow's own data: an offer (with the notices a seller or buyer must read) and a
// person's purchases and sales, each in plain words with the next step. Pure over `PayDeps`, so the chain, the clock and the
// contract are all injected. Deadlines are the chain's (an order's own times) and `now` is the chain's latest block time,
// which the page reads; it only decides which side of a deadline we are on.
import { ESCROW_NATIVE_TOKEN, ESCROW_ORDER_STATE as S } from '@liro/abi';
import { formatUnits } from 'viem';
import { fmtDateTime } from '../format.ts';
import {
	arbiterNotices,
	checkoutLines,
	confirmWindowNotice,
	type Notice,
	normalizeAccount
} from './offerChecks.ts';
import {
	type EscrowLogs,
	type EscrowOffer,
	type EscrowOrder,
	type EscrowViews,
	type Hex,
	isUnknownOffer
} from './escrowViews.ts';

export const COPY = {
	unavailable: 'Payments are not available on this network yet.',
	unavailableDetail:
		'Paid access needs the escrow contract, and none has been deployed and reviewed for this network. Nothing here can take or move money.',
	noOffer: 'No offer with that id was found on this network.',
	noOrders: 'No orders found for this account.',
	free: 'Anyone can read these pages. Paying is done from your own signer or wallet; this page never holds a key or sends money.',
	closedOffer: 'The seller has closed this offer to new orders.',
	tokenUnits: (units: string, token: string) => `${units} units of the token at ${token}`,
	readyToWithdraw: (amount: string) => `Ready to withdraw: ${amount}`
} as const;

export interface PayDeps {
	/** the pages need only these three reads; the deployment's immutables are for the identity check */
	views: Pick<EscrowViews, 'offer' | 'order' | 'creditOf'>;
	logs: EscrowLogs;
	/** seconds since 1970: the chain's latest block time, which only decides which side of a deadline we are on */
	now(): number;
}

const isNative = (t: Hex) => t.toLowerCase() === ESCROW_NATIVE_TOKEN;
const isEmptyOffer = (o: EscrowOffer) => normalizeAccount(o.payee) === null;

/** `1.5 QOR` for the native coin; a token is shown in its own units, since its decimals are not read here. */
export function priceText(token: Hex, price: bigint): string {
	if (isNative(token)) return `${formatUnits(price, 18)} QOR`;
	return COPY.tokenUnits(price.toString(), token);
}

export interface OfferView {
	offerId: Hex;
	payee: Hex;
	/** null when the offer names no arbiter */
	arbiter: Hex | null;
	price: string;
	open: boolean;
	termsHash: Hex;
	/** the warnings, most important first */
	notices: Notice[];
	/** what checkout says: the refund, the windows, how a dispute ends */
	checkout: string[];
	/** how many orders have been paid against it */
	orders: number;
}

export async function loadOffer(
	deps: PayDeps,
	offerId: Hex,
	/** the account the person looking gave, if any: only the offer's own seller gets the seller's wording */
	viewer?: Hex
): Promise<OfferView | null> {
	let o: EscrowOffer;
	try {
		o = await deps.views.offer(offerId);
	} catch (e) {
		if (isUnknownOffer(e)) return null;
		throw e;
	}
	if (isEmptyOffer(o)) return null;
	const paid = await deps.logs.paidForOffers([offerId]);
	const terms = {
		payee: o.payee,
		arbiter: o.arbiter,
		confirmWindowSeconds: o.confirmWindow,
		disputeWindowSeconds: o.disputeWindow
	};
	const notices = [
		...arbiterNotices(
			terms,
			paid.map((p) => p.payer),
			viewer !== undefined && normalizeAccount(viewer) === normalizeAccount(o.payee)
				? 'seller'
				: 'buyer'
		),
		...confirmWindowNotice(terms)
	];
	return {
		offerId,
		payee: o.payee,
		arbiter: normalizeAccount(o.arbiter) as Hex | null,
		price: priceText(o.token, o.price),
		open: o.open,
		termsHash: o.termsHash,
		notices,
		checkout: checkoutLines(terms),
		orders: paid.length
	};
}

export type Role = 'buyer' | 'seller';
export interface OrderStatus {
	label: string;
	detail: string;
	/** what this person can do next, or null when there is nothing to do */
	next: string | null;
}
export interface OrderView {
	orderId: Hex;
	offerId: Hex;
	role: Role;
	amount: string;
	status: OrderStatus;
}

const at = (sec: bigint | number) => fmtDateTime(Number(sec));

/** The plain-language state of an order for one side of it. `now` is in seconds. */
export function orderStatus(
	order: EscrowOrder,
	offer: EscrowOffer,
	role: Role,
	now: number
): OrderStatus {
	const buyer = role === 'buyer';
	switch (order.state) {
		case S.PAID:
			// the seller may still deliver at exactly `deliverBy`, and the contract's refund() reverts until one second later
			if (BigInt(now) > order.deliverBy)
				return {
					label: 'Not delivered in time',
					detail: `The seller had until ${at(order.deliverBy)} to deliver.`,
					next: buyer
						? 'You can get your money back without the seller’s permission: anyone can trigger the refund, then you withdraw it.'
						: 'The buyer can now be refunded.'
				};
			return {
				label: 'Paid, waiting for delivery',
				detail: `The seller has until ${at(order.deliverBy)} to deliver.`,
				next: null
			};
		case S.DELIVERED: {
			const end = order.deliveredAt + BigInt(offer.confirmWindow);
			if (BigInt(now) < end)
				return {
					label: 'Delivered',
					detail: buyer
						? `You have until ${at(end)} to confirm or dispute.`
						: `The buyer has until ${at(end)} to confirm or dispute. After that you can claim.`,
					next: buyer
						? 'Open the document, then confirm. If it does not open, dispute before the deadline.'
						: null
				};
			return {
				label: 'Delivered, the dispute window has passed',
				detail: `The window closed at ${at(end)}.`,
				next: buyer ? null : 'You can claim the payment now.'
			};
		}
		case S.CLAIMABLE:
			return {
				label: 'Confirmed',
				detail: 'The buyer confirmed.',
				next: buyer ? null : 'You can claim the payment now.'
			};
		case S.DISPUTED: {
			const end = order.disputedAt + BigInt(offer.disputeWindow);
			const named = normalizeAccount(offer.arbiter) !== null;
			if (BigInt(now) < end)
				return {
					label: 'In dispute',
					detail: named
						? `The arbiter can decide until ${at(end)}. After that the price is split in half.`
						: `It can be split in half after ${at(end)}.`,
					next: null
				};
			return {
				label: 'In dispute, ready to split',
				detail: `The dispute period ended at ${at(end)}.`,
				next: 'Anyone can now split the price in half; each side then withdraws their share.'
			};
		}
		case S.CLOSED:
			return {
				label: 'Closed',
				detail:
					'The order is finished; any money owed was credited to the account that is owed it.',
				next: 'If anything was credited to you, you can withdraw it.'
			};
		default:
			return { label: 'No such order', detail: '', next: null };
	}
}

async function viewsFor(deps: PayDeps, events: { orderId: Hex; offerId: Hex }[], role: Role) {
	const out: OrderView[] = [];
	for (const e of events) {
		const { order, offer } = await deps.views.order(e.orderId);
		out.push({
			orderId: e.orderId,
			offerId: e.offerId,
			role,
			amount: priceText(offer.token, order.amount),
			status: orderStatus(order, offer, role, deps.now())
		});
	}
	return out;
}

/** Orders this account paid. */
export async function loadPurchases(deps: PayDeps, account: Hex): Promise<OrderView[]> {
	return viewsFor(deps, await deps.logs.paidBy(account), 'buyer');
}

/** Orders paid against offers this account created. */
export async function loadSales(deps: PayDeps, account: Hex): Promise<OrderView[]> {
	const offers = await deps.logs.offersBy(account);
	return viewsFor(deps, await deps.logs.paidForOffers(offers), 'seller');
}

/** What this account can withdraw in the native coin (tokens are read per token when a person names one). */
export async function nativeCredit(deps: PayDeps, account: Hex): Promise<string | null> {
	const c = await deps.views.creditOf(ESCROW_NATIVE_TOKEN as Hex, account);
	return c === 0n ? null : COPY.readyToWithdraw(priceText(ESCROW_NATIVE_TOKEN as Hex, c));
}
