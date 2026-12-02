import { ESCROW_NATIVE_TOKEN, ESCROW_ORDER_STATE as S } from '@liro/abi';
import { PROFILES } from '@liro/envelope';
import { keccak256 } from 'viem';
import { describe, expect, it } from 'vitest';
import { EscrowChainError, liveEscrow } from '../src/lib/pay/escrowChain.ts';
import {
	asAccount,
	asId,
	type EscrowLogs,
	type EscrowOffer,
	type EscrowOrder,
	type EscrowViews,
	type Hex,
	viemEscrowLogs,
	viemEscrowViews
} from '../src/lib/pay/escrowViews.ts';
import {
	COPY,
	loadOffer,
	loadPurchases,
	loadSales,
	nativeCredit,
	orderStatus,
	priceText
} from '../src/lib/pay/model.ts';

const a = (n: number): Hex => `0x${n.toString(16).padStart(2, '0').repeat(20)}`;
const id = (n: number): Hex => `0x${n.toString(16).padStart(2, '0').repeat(32)}`;
const DAY = 86_400;
const NOW = 1_800_000_000;
const offer = (over: Partial<EscrowOffer> = {}): EscrowOffer => ({
	payee: a(0xaa),
	open: true,
	deliverWindow: 2 * DAY,
	confirmWindow: DAY,
	disputeWindow: 3 * DAY,
	token: ESCROW_NATIVE_TOKEN as Hex,
	price: 1_500_000_000_000_000_000n,
	arbiter: a(0xbb),
	termsHash: id(7),
	...over
});
const order = (over: Partial<EscrowOrder> = {}): EscrowOrder => ({
	payer: a(0xcc),
	paidAt: BigInt(NOW - DAY),
	deliverBy: BigInt(NOW + DAY),
	state: S.PAID,
	amount: 1_500_000_000_000_000_000n,
	deliveredAt: 0n,
	disputedAt: 0n,
	offerIx: 1,
	reqCommit: id(9),
	...over
});

describe('no escrow, no payments', () => {
	it('is null while the profile has no escrow address, so the page says payments are not available', () => {
		expect(liveEscrow({ profile: PROFILES.diana })).toBeNull();
		expect(COPY.unavailable).toBe('Payments are not available on this network yet.');
	});

	const CODE = '0x6001600055';
	const withEscrow = (hashes: string[]) => {
		const dep = PROFILES.diana.deployments.v2;
		if (!dep) throw new Error('no v2');
		return {
			...PROFILES.diana,
			deployments: {
				...PROFILES.diana.deployments,
				v2: { ...dep, escrow: { address: a(0xee), codeHashes: hashes } }
			}
		};
	};
	const client = (over: { chainId?: number; code?: string } = {}) =>
		({
			getChainId: async () => over.chainId ?? 9800,
			getCode: async () => over.code ?? CODE
		}) as never;

	it('believes the contract only on the right chain with the pinned code', async () => {
		const ok = liveEscrow({ profile: withEscrow([keccak256(CODE)]), client: client() });
		expect(ok?.address).toBe(a(0xee));
		await expect(ok?.verifyIdentity()).resolves.toBeUndefined();
		const wrongChain = liveEscrow({
			profile: withEscrow([keccak256(CODE)]),
			client: client({ chainId: 1 })
		});
		await expect(wrongChain?.verifyIdentity()).rejects.toMatchObject({ code: 'WRONG_CHAIN' });
		const wrongCode = liveEscrow({ profile: withEscrow([id(1)]), client: client() });
		await expect(wrongCode?.verifyIdentity()).rejects.toMatchObject({ code: 'WRONG_CODE' });
		const noCode = liveEscrow({
			profile: withEscrow([keccak256(CODE)]),
			client: client({ code: '0x' })
		});
		await expect(noCode?.verifyIdentity()).rejects.toBeInstanceOf(EscrowChainError);
		const noPin = liveEscrow({ profile: withEscrow([]), client: client() });
		await expect(noPin?.verifyIdentity()).rejects.toMatchObject({ code: 'NO_PIN' });
	});

	it('does not cache a failed check', async () => {
		let chainId = 1;
		const c = { getChainId: async () => chainId, getCode: async () => CODE } as never;
		const e = liveEscrow({ profile: withEscrow([keccak256(CODE)]), client: c });
		await expect(e?.verifyIdentity()).rejects.toBeDefined();
		chainId = 9800;
		await expect(e?.verifyIdentity()).resolves.toBeUndefined();
	});
});

describe('reading the contract', () => {
	it('decodes an offer and an order whether the node answers with tuples or objects, and lower-cases accounts', async () => {
		const o = offer();
		const od = order();
		const client = {
			readContract: async (r: { functionName: string }) => {
				if (r.functionName === 'offer')
					return [
						o.payee.toUpperCase().replace('0X', '0x'),
						true,
						172800,
						86400,
						259200,
						o.token,
						o.price,
						o.arbiter,
						o.termsHash
					];
				if (r.functionName === 'order')
					return {
						od: { ...od },
						o: { ...o }
					};
				return 5n;
			}
		};
		const v = viemEscrowViews(client as never, a(0xee));
		expect(await v.offer(id(1))).toEqual(o);
		const got = await v.order(id(2));
		expect(got.order).toEqual(od);
		expect(got.offer).toEqual(o);
		expect(await v.creditOf(ESCROW_NATIVE_TOKEN as Hex, a(1))).toBe(5n);
	});

	it('scans events in block ranges from the deployment, with the right filter, and never asks for no offers', async () => {
		const asked: { from: bigint; to: bigint; args: unknown; name: string }[] = [];
		const client = {
			getBlockNumber: async () => 25_000n,
			getContractEvents: async (r: {
				eventName: string;
				args: unknown;
				fromBlock: bigint;
				toBlock: bigint;
			}) => {
				asked.push({ from: r.fromBlock, to: r.toBlock, args: r.args, name: r.eventName });
				return r.fromBlock === 15_000n
					? [
							{
								args: {
									orderId: id(1).toUpperCase().replace('0X', '0x'),
									offerId: id(2),
									payer: a(3),
									amount: 9n
								}
							}
						]
					: [];
			}
		};
		const logs = viemEscrowLogs(client as never, a(0xee), 5_000n, 10_000n);
		const paid = await logs.paidBy(a(3));
		expect(asked.map((x) => [x.from, x.to])).toEqual([
			[5_000n, 14_999n],
			[15_000n, 24_999n],
			[25_000n, 25_000n]
		]);
		expect(asked.every((x) => x.name === 'OrderPaid')).toBe(true);
		expect(paid).toEqual([{ orderId: id(1), offerId: id(2), payer: a(3), amount: 9n }]); // the one hit, lower-cased
		asked.length = 0;
		expect(await logs.paidForOffers([])).toEqual([]);
		expect(asked).toEqual([]);
	});

	it('reads an event answer by position or by name', async () => {
		const client = {
			getBlockNumber: async () => 5_000n,
			getContractEvents: async () => [{ args: [id(1), id(2), a(3), 9n] }]
		};
		const logs = viemEscrowLogs(client as never, a(0xee), 0n);
		expect(await logs.paidBy(a(3))).toEqual([
			{ orderId: id(1), offerId: id(2), payer: a(3), amount: 9n }
		]);
	});

	it('refuses a malformed id or account instead of sending it', () => {
		expect(asId(id(1))).toBe(id(1));
		expect(asId('0x12')).toBeNull();
		expect(asId(`${id(1)} `)).toBeNull();
		expect(asId(undefined)).toBeNull();
		expect(asAccount(a(1))).toBe(a(1));
		expect(asAccount(id(1))).toBeNull();
	});
});

describe('what an order means to each side, at each time', () => {
	const o = offer();
	const st = (od: Partial<EscrowOrder>, role: 'buyer' | 'seller', now = NOW) =>
		orderStatus(order(od), o, role, now);

	it('paid: waiting, then not delivered in time, and the buyer is told the refund is theirs to trigger', () => {
		expect(st({}, 'buyer').label).toBe('Paid, waiting for delivery');
		const late = st({}, 'buyer', NOW + DAY + 1);
		expect(late.label).toBe('Not delivered in time');
		// at exactly deliverBy the seller may still deliver: no refund yet
		expect(st({}, 'buyer', NOW + DAY).label).toBe('Paid, waiting for delivery');
		expect(late.next).toMatch(
			/without the seller’s permission.*anyone can trigger the refund.*you withdraw it/
		);
		expect(late.next).not.toMatch(/automatic/i);
		expect(st({}, 'seller', NOW + DAY + 1).next).toBe('The buyer can now be refunded.');
	});

	it('delivered: the buyer has the confirm window, then the seller may claim', () => {
		const delivered = { state: S.DELIVERED, deliveredAt: BigInt(NOW) };
		expect(st(delivered, 'buyer').label).toBe('Delivered');
		expect(st(delivered, 'buyer').next).toMatch(/confirm/);
		expect(st(delivered, 'seller').next).toBeNull();
		const after = NOW + DAY; // the window is exactly one day: the boundary is "closed"
		expect(st(delivered, 'seller', after).next).toBe('You can claim the payment now.');
		expect(st(delivered, 'buyer', after).next).toBeNull();
		expect(st(delivered, 'seller', after - 1).next).toBeNull();
	});

	it('confirmed, disputed (with and without an arbiter), closed', () => {
		expect(st({ state: S.CLAIMABLE }, 'seller').next).toBe('You can claim the payment now.');
		const disputed = { state: S.DISPUTED, disputedAt: BigInt(NOW) };
		expect(st(disputed, 'buyer').detail).toMatch(/arbiter can decide until.*split in half/);
		expect(orderStatus(order(disputed), offer({ arbiter: a(0) }), 'buyer', NOW).detail).toMatch(
			/can be split in half after/
		);
		const done = st(disputed, 'buyer', NOW + 3 * DAY);
		expect(done.label).toBe('In dispute, ready to split');
		expect(done.next).toMatch(/Anyone can now split.*withdraw/);
		expect(st({ state: S.CLOSED }, 'buyer').label).toBe('Closed');
		expect(st({ state: S.CLOSED }, 'seller').next).toBe(
			'If anything was credited to you, you can withdraw it.'
		);
		expect(st({ state: S.NONE }, 'buyer').label).toBe('No such order');
	});
});

describe('the pages’ data', () => {
	const views = (
		offers: Record<string, EscrowOffer>,
		orders: Record<string, EscrowOrder>,
		credit = 0n
	): EscrowViews => ({
		offer: async (i) => offers[i] ?? offer({ payee: a(0) }),
		order: async (i) => {
			const od = orders[i] as EscrowOrder;
			return { order: od, offer: offer() };
		},
		immutables: async () => ({ tokenAdmin: a(1), tokenDelay: 1n, nativeQuantum: 1n }),
		creditOf: async () => credit
	});
	const logs = (over: Partial<EscrowLogs> = {}): EscrowLogs => ({
		offersBy: async () => [],
		paidBy: async () => [],
		paidForOffers: async () => [],
		...over
	});
	const deps = (v: EscrowViews, l: EscrowLogs) => ({ views: v, logs: l, now: () => NOW });

	it('an offer shows its price, and warns when the arbiter is also a buyer or the window is short', async () => {
		const o = offer();
		const d = deps(
			views({ [id(1)]: o }, {}),
			logs({
				paidForOffers: async () => [{ orderId: id(5), offerId: id(1), payer: a(0xbb), amount: 1n }]
			})
		);
		const v = await loadOffer(d, id(1));
		expect(v?.price).toBe('1.5 QOR');
		expect(v?.orders).toBe(1);
		expect(v?.notices.map((n) => n.id)).toEqual(['arbiter-reads-free']);
		// a buyer (or an unknown reader) is told what it means for them; only the offer's own seller is told to change it
		expect(v?.notices[0]?.text).not.toMatch(/Name a different arbiter/);
		expect(v?.notices[0]?.text).toMatch(/can read for free/);
		const mine = await loadOffer(d, id(1), a(0xaa));
		expect(mine?.notices[0]?.text).toMatch(/Name a different arbiter/);
		const someoneElse = await loadOffer(d, id(1), a(0xcc));
		expect(someoneElse?.notices[0]?.text).not.toMatch(/Name a different arbiter/);
		expect(v?.checkout[1]).toMatch(/24 hours/);
		const short = await loadOffer(
			deps(views({ [id(1)]: offer({ confirmWindow: 3600 }) }, {}), logs()),
			id(1)
		);
		expect(short?.notices.map((n) => n.id)).toEqual(['short-confirm-window']);
		const sellerArbiter = await loadOffer(
			deps(views({ [id(1)]: offer({ arbiter: a(0xaa) }) }, {}), logs()),
			id(1)
		);
		expect(sellerArbiter?.notices.map((n) => n.id)).toEqual(['no-independent-arbiter']);
		expect(sellerArbiter?.checkout[2]).toMatch(/\(the seller\)/);
	});

	it('an unknown offer is null, not an empty offer', async () => {
		expect(await loadOffer(deps(views({}, {}), logs()), id(1))).toBeNull();
	});

	it('a token price is shown in its own units, never as QOR', () => {
		expect(priceText(ESCROW_NATIVE_TOKEN as Hex, 10n ** 17n)).toBe('0.1 QOR');
		expect(priceText(a(0x77), 250n)).toBe(`250 units of the token at ${a(0x77)}`);
	});

	it('purchases and sales are each read from their own side', async () => {
		const orders = { [id(5)]: order() };
		const l = logs({
			paidBy: async () => [{ orderId: id(5), offerId: id(1), payer: a(0xcc), amount: 1n }],
			offersBy: async () => [id(1)],
			paidForOffers: async (ids) =>
				ids.length ? [{ orderId: id(5), offerId: id(1), payer: a(0xcc), amount: 1n }] : []
		});
		const d = deps(views({}, orders), l);
		const bought = await loadPurchases(d, a(0xcc));
		expect(bought).toHaveLength(1);
		expect(bought[0]?.role).toBe('buyer');
		expect(bought[0]?.amount).toBe('1.5 QOR');
		const sold = await loadSales(d, a(0xaa));
		expect(sold[0]?.role).toBe('seller');
		expect(await loadSales(deps(views({}, orders), logs()), a(0xdd))).toEqual([]);
	});

	it('what is ready to withdraw is shown only when there is something', async () => {
		expect(await nativeCredit(deps(views({}, {}, 0n), logs()), a(1))).toBeNull();
		expect(await nativeCredit(deps(views({}, {}, 2n * 10n ** 18n), logs()), a(1))).toBe(
			'Ready to withdraw: 2 QOR'
		);
	});
});

describe('what a seller is told about collecting access requests', () => {
	it('says the payee must be a person’s account with a registered key, and that a council cannot collect', async () => {
		const { payCopy } = await import('../src/lib/copy/strings.ts');
		expect(payCopy.sellerPayee).toMatch(/person’s account with a registered key/);
		expect(payCopy.sellerPayee).toMatch(/A council cannot collect them: set a payout account/);
	});
});
