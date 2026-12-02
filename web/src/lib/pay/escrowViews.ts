// LiroEscrow read from a deployed chain through viem: the contract's views and the events that find a person's offers and
// orders. Nothing here writes (a payment is made from the person's own signer or wallet; this page never holds a key). The ABI
// is the one the contract was built from (`@liro/abi`).
import { liroEscrowAbi } from '@liro/abi';
import type { PublicClient } from 'viem';

export type Hex = `0x${string}`;

export interface EscrowOffer {
	payee: Hex;
	open: boolean;
	deliverWindow: number;
	confirmWindow: number;
	disputeWindow: number;
	token: Hex;
	price: bigint;
	arbiter: Hex;
	termsHash: Hex;
}
export interface EscrowOrder {
	payer: Hex;
	paidAt: bigint;
	deliverBy: bigint;
	state: number;
	amount: bigint;
	deliveredAt: bigint;
	disputedAt: bigint;
	offerIx: number;
	reqCommit: Hex;
}
export interface PaidEvent {
	orderId: Hex;
	offerId: Hex;
	payer: Hex;
	amount: bigint;
}

export interface EscrowImmutables {
	tokenAdmin: Hex;
	tokenDelay: bigint;
	nativeQuantum: bigint;
}
export interface EscrowViews {
	offer(offerId: Hex): Promise<EscrowOffer>;
	/** the three values fixed at deployment, which the pinned code hash cannot cover (they are masked out of it) */
	immutables(): Promise<EscrowImmutables>;
	order(orderId: Hex): Promise<{ order: EscrowOrder; offer: EscrowOffer }>;
	creditOf(token: Hex, account: Hex): Promise<bigint>;
}
export interface EscrowLogs {
	/** The ids of the offers this account created. */
	offersBy(payee: Hex): Promise<Hex[]>;
	/** The orders this account paid. */
	paidBy(payer: Hex): Promise<PaidEvent[]>;
	/** The orders paid against these offers. */
	paidForOffers(offerIds: readonly Hex[]): Promise<PaidEvent[]>;
}

const ID = /^0x[0-9a-fA-F]{64}$/;
const ACCOUNT = /^0x[0-9a-fA-F]{40}$/;
/** An offer or order id as lower-case 0x hex, or null when it is not one (so a typed or linked value is never sent as is). */
export const asId = (s: unknown): Hex | null =>
	typeof s === 'string' && ID.test(s) ? (s.toLowerCase() as Hex) : null;
export const asAccount = (s: unknown): Hex | null =>
	typeof s === 'string' && ACCOUNT.test(s) ? (s.toLowerCase() as Hex) : null;

/** The contract may answer with a tuple or an object; both are read by position. */
const at = <T>(r: unknown, i: number, name: string): T => {
	if (Array.isArray(r)) return r[i] as T;
	return (r as Record<string, unknown>)[name] as T;
};
const lower = (h: unknown): Hex => String(h).toLowerCase() as Hex;

function offerOf(r: unknown): EscrowOffer {
	return {
		payee: lower(at(r, 0, 'payee')),
		open: Boolean(at(r, 1, 'open')),
		deliverWindow: Number(at<number | bigint>(r, 2, 'deliverWindow')),
		confirmWindow: Number(at<number | bigint>(r, 3, 'confirmWindow')),
		disputeWindow: Number(at<number | bigint>(r, 4, 'disputeWindow')),
		token: lower(at(r, 5, 'token')),
		price: BigInt(at<bigint>(r, 6, 'price')),
		arbiter: lower(at(r, 7, 'arbiter')),
		termsHash: lower(at(r, 8, 'termsHash'))
	};
}
function orderOf(r: unknown): EscrowOrder {
	return {
		payer: lower(at(r, 0, 'payer')),
		paidAt: BigInt(at<bigint>(r, 1, 'paidAt')),
		deliverBy: BigInt(at<bigint>(r, 2, 'deliverBy')),
		state: Number(at<number | bigint>(r, 3, 'state')),
		amount: BigInt(at<bigint>(r, 4, 'amount')),
		deliveredAt: BigInt(at<bigint>(r, 5, 'deliveredAt')),
		disputedAt: BigInt(at<bigint>(r, 6, 'disputedAt')),
		offerIx: Number(at<number | bigint>(r, 7, 'offerIx')),
		reqCommit: lower(at(r, 8, 'reqCommit'))
	};
}

/**
 * Whether an error is the contract's `UnknownOffer` revert (an offer id nobody created), however viem wraps it: by the decoded
 * error name anywhere in the cause chain, or by the signature in a node's message.
 */
export function isUnknownOffer(e: unknown): boolean {
	const seen = new Set<unknown>();
	for (
		let x: unknown = e;
		x && typeof x === 'object' && !seen.has(x);
		x = (x as { cause?: unknown }).cause
	) {
		seen.add(x);
		const o = x as {
			name?: unknown;
			message?: unknown;
			data?: { errorName?: unknown };
			errorName?: unknown;
		};
		if (o.errorName === 'UnknownOffer' || o.data?.errorName === 'UnknownOffer') return true;
		if (typeof o.message === 'string' && /UnknownOffer/.test(o.message)) return true;
	}
	return false;
}

const ZERO_ACCOUNT = `0x${'00'.repeat(20)}` as Hex;
const emptyOffer = (): EscrowOffer => ({
	payee: ZERO_ACCOUNT,
	open: false,
	deliverWindow: 0,
	confirmWindow: 0,
	disputeWindow: 0,
	token: ZERO_ACCOUNT,
	price: 0n,
	arbiter: ZERO_ACCOUNT,
	termsHash: `0x${'00'.repeat(32)}` as Hex
});

export type ReadClient = Pick<PublicClient, 'readContract'>;

export function viemEscrowViews(client: ReadClient, address: Hex): EscrowViews {
	const read = (functionName: string, args: readonly unknown[]) =>
		client.readContract({
			address,
			abi: liroEscrowAbi,
			functionName,
			args
		} as never) as Promise<unknown>;
	return {
		async offer(offerId) {
			// the contract reverts for an offer nobody created: that is "no such offer", not a failure to read
			try {
				return offerOf(await read('offer', [offerId]));
			} catch (e) {
				if (isUnknownOffer(e)) return emptyOffer();
				throw e;
			}
		},
		async order(orderId) {
			const r = await read('order', [orderId]);
			return { order: orderOf(at(r, 0, 'od')), offer: offerOf(at(r, 1, 'o')) };
		},
		async immutables() {
			const [tokenAdmin, tokenDelay, nativeQuantum] = await Promise.all([
				read('tokenAdmin', []),
				read('tokenDelay', []),
				read('nativeQuantum', [])
			]);
			return {
				tokenAdmin: lower(tokenAdmin),
				tokenDelay: BigInt(tokenDelay as bigint),
				nativeQuantum: BigInt(nativeQuantum as bigint)
			};
		},
		async creditOf(token, account) {
			return BigInt((await read('creditOf', [token, account])) as bigint);
		}
	};
}

export type LogClient = Pick<PublicClient, 'getContractEvents' | 'getBlockNumber'>;

/**
 * Events are read in block ranges, because a public node refuses a scan of the whole chain at once. The scan starts at
 * `fromBlock` (the deployment's block) and each answer is held to the contract's own address and event.
 */
export function viemEscrowLogs(
	client: LogClient,
	address: Hex,
	fromBlock: bigint,
	startRange = 100_000n
): EscrowLogs {
	// A node that refuses a range is answered by halving it (down to MIN_RANGE), and the size that worked is kept for the next
	// scan: a month of blocks is then tens of requests, not hundreds.
	const MIN_RANGE = 1_000n;
	let range = startRange;
	async function scan<T>(
		eventName: string,
		args: Record<string, unknown>,
		pick: (a: unknown) => T
	) {
		const head = await client.getBlockNumber();
		const out: T[] = [];
		for (let from = fromBlock; from <= head;) {
			const to = from + range - 1n < head ? from + range - 1n : head;
			let logs: { args: unknown }[];
			try {
				logs = (await client.getContractEvents({
					address,
					abi: liroEscrowAbi,
					eventName,
					args,
					fromBlock: from,
					toBlock: to
				} as never)) as unknown as { args: unknown }[];
			} catch (e) {
				if (range <= MIN_RANGE) throw e;
				range = range / 2n < MIN_RANGE ? MIN_RANGE : range / 2n;
				continue;
			}
			for (const l of logs) out.push(pick(l.args));
			from = to + 1n;
		}
		return out;
	}
	const paid = (a: unknown): PaidEvent => ({
		orderId: lower(at(a, 0, 'orderId')),
		offerId: lower(at(a, 1, 'offerId')),
		payer: lower(at(a, 2, 'payer')),
		amount: BigInt(at<bigint>(a, 3, 'amount'))
	});
	return {
		offersBy: (payee) => scan('OfferCreated', { payee }, (a) => lower(at(a, 0, 'offerId'))),
		paidBy: (payer) => scan('OrderPaid', { payer }, paid),
		paidForOffers: async (offerIds) =>
			offerIds.length === 0 ? [] : scan('OrderPaid', { offerId: [...offerIds] }, paid)
	};
}
