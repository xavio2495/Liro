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

export interface EscrowViews {
	offer(offerId: Hex): Promise<EscrowOffer>;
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
			return offerOf(await read('offer', [offerId]));
		},
		async order(orderId) {
			const r = await read('order', [orderId]);
			return { order: orderOf(at(r, 0, 'od')), offer: offerOf(at(r, 1, 'o')) };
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
	range = 10_000n
): EscrowLogs {
	async function scan<T>(
		eventName: string,
		args: Record<string, unknown>,
		pick: (a: unknown) => T
	) {
		const head = await client.getBlockNumber();
		const out: T[] = [];
		for (let from = fromBlock; from <= head; from += range) {
			const to = from + range - 1n < head ? from + range - 1n : head;
			const logs = (await client.getContractEvents({
				address,
				abi: liroEscrowAbi,
				eventName,
				args,
				fromBlock: from,
				toBlock: to
			} as never)) as unknown as { args: unknown }[];
			for (const l of logs) out.push(pick(l.args));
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
