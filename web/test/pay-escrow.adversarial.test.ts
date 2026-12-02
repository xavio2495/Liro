// dev-tester's probes of the paid-access read side (9760460): the identity check against the pinned escrow code, a missing
// offer, deadline boundaries and the cost of reading events. `it.fails` marks a known gap: flip it to `it` when it is fixed.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
	ESCROW_NATIVE_TOKEN,
	ESCROW_ORDER_STATE as S,
	IMMUTABLE_RANGES,
	RUNTIME_CODE_HASHES
} from '@liro/abi';
import { PROFILES } from '@liro/envelope';
import { keccak256 } from 'viem';
import { describe, expect, it, vi } from 'vitest';
import { liveEscrow, maskedCodeHash } from '../src/lib/pay/escrowChain.ts';
import {
	type EscrowOffer,
	type EscrowOrder,
	type Hex,
	viemEscrowLogs
} from '../src/lib/pay/escrowViews.ts';
import { loadOffer, orderStatus } from '../src/lib/pay/model.ts';

const here = dirname(fileURLToPath(import.meta.url));
const artifact = JSON.parse(
	readFileSync(join(here, '..', '..', 'contracts/out-v2/LiroEscrow.sol/LiroEscrow.json'), 'utf8')
) as { deployedBytecode: { object: string } };

/** The runtime code of an escrow deployed with these constructor arguments: the compiler's code with its 32-byte immutable slots filled. */
function deployedCode(fill: number): Hex {
	const bytes = Buffer.from(artifact.deployedBytecode.object.replace(/^0x/, ''), 'hex');
	for (const [start, length] of IMMUTABLE_RANGES.LiroEscrow)
		bytes.fill(fill, start, start + length);
	return `0x${bytes.toString('hex')}`;
}

const a = (n: number): Hex => `0x${n.toString(16).padStart(2, '0').repeat(20)}`;
const profileWith = (codeHashes: string[]) => {
	const dep = PROFILES.diana.deployments.v2;
	if (!dep) throw new Error('no v2');
	return {
		...PROFILES.diana,
		deployments: {
			...PROFILES.diana.deployments,
			v2: { ...dep, escrow: { address: a(0xee), codeHashes } }
		}
	};
};
const SETTINGS = { tokenAdmin: a(0x01), tokenDelay: 3600n, nativeQuantum: 1n };
/** a second deployment of the same reviewed code, with other constructor arguments */
const OTHER_SETTINGS = { tokenAdmin: a(0x7e), tokenDelay: 7_200n, nativeQuantum: 1_000n };
const clientWith = (code: string, settings: Record<string, unknown> = SETTINGS) =>
	({
		getChainId: async () => 9800,
		getCode: async () => code,
		readContract: async ({ functionName }: { functionName: string }) => settings[functionName]
	}) as never;

describe('the escrow identity check', () => {
	it('accepts a real deployment (its immutables filled in) against the package pin', async () => {
		const e = liveEscrow({
			profile: profileWith([RUNTIME_CODE_HASHES.LiroEscrow]),
			client: clientWith(deployedCode(0x11)),
			expectImmutables: SETTINGS
		});
		await expect(e?.verifyIdentity()).resolves.toBeUndefined();
	});
	it('accepts a second deployment with other constructor arguments against the same pin', async () => {
		const e = liveEscrow({
			profile: profileWith([RUNTIME_CODE_HASHES.LiroEscrow]),
			client: clientWith(deployedCode(0x7e), OTHER_SETTINGS),
			expectImmutables: OTHER_SETTINGS
		});
		await expect(e?.verifyIdentity()).resolves.toBeUndefined();
	});
	it('refuses code with one byte changed outside the immutable slots', async () => {
		const bytes = Buffer.from(deployedCode(0x11).slice(2), 'hex');
		const [start] = IMMUTABLE_RANGES.LiroEscrow[0] as readonly number[];
		bytes[(start as number) - 1] ^= 0xff;
		const e = liveEscrow({
			profile: profileWith([RUNTIME_CODE_HASHES.LiroEscrow]),
			client: clientWith(`0x${bytes.toString('hex')}`)
		});
		await expect(e?.verifyIdentity()).rejects.toMatchObject({ code: 'WRONG_CODE' });
	});
	it('still accepts an exact per-deployment hash (the stricter pin: it includes the constructor arguments)', async () => {
		const code = deployedCode(0x11);
		const e = liveEscrow({ profile: profileWith([keccak256(code)]), client: clientWith(code) });
		await expect(e?.verifyIdentity()).resolves.toBeUndefined();
	});
	it('refuses a masked-looking pin of different code', async () => {
		const e = liveEscrow({
			profile: profileWith([RUNTIME_CODE_HASHES.LiroKeyStatus]),
			client: clientWith(deployedCode(0x11))
		});
		await expect(e?.verifyIdentity()).rejects.toMatchObject({ code: 'WRONG_CODE' });
	});
});

const terms = (over: Partial<EscrowOffer> = {}): EscrowOffer => ({
	payee: a(0xaa),
	open: true,
	deliverWindow: 86_400,
	confirmWindow: 86_400,
	disputeWindow: 3 * 86_400,
	token: ESCROW_NATIVE_TOKEN as Hex,
	price: 1n,
	arbiter: a(0xbb),
	termsHash: `0x${'07'.repeat(32)}`,
	...over
});
const ord = (over: Partial<EscrowOrder> = {}): EscrowOrder => ({
	payer: a(0xcc),
	paidAt: 0n,
	deliverBy: 1_000_000n,
	state: S.PAID,
	amount: 1n,
	deliveredAt: 0n,
	disputedAt: 0n,
	offerIx: 1,
	reqCommit: `0x${'09'.repeat(32)}`,
	...over
});

describe('a mistyped offer id', () => {
	it('is "no such offer", not "the chain could not be read": the contract REVERTS for an unknown offer', async () => {
		const revert = Object.assign(
			new Error(
				'The contract function "offer" reverted with the following signature: UnknownOffer()'
			),
			{
				name: 'ContractFunctionExecutionError'
			}
		);
		const deps = {
			views: {
				offer: async () => {
					throw revert;
				},
				order: async () => {
					throw revert;
				},
				creditOf: async () => 0n
			},
			logs: { offersBy: async () => [], paidBy: async () => [], paidForOffers: async () => [] },
			now: () => 0
		};
		await expect(loadOffer(deps, `0x${'ab'.repeat(32)}`)).resolves.toBeNull();
	});
});

describe('the deadline second', () => {
	it('at exactly deliverBy the seller may still deliver and refund() still reverts: the page must not offer the refund yet', () => {
		const s = orderStatus(ord({ deliverBy: 1_000_000n }), terms(), 'buyer', 1_000_000);
		expect(s.label).not.toBe('Not delivered in time');
	});
	it('one second later the refund is open', () => {
		expect(orderStatus(ord({ deliverBy: 1_000_000n }), terms(), 'buyer', 1_000_001).label).toBe(
			'Not delivered in time'
		);
	});
	it('a delivered order flips from "dispute" to "claim" at exactly deliveredAt + confirmWindow (the contract: dispute before, claim from)', () => {
		const o = ord({ state: S.DELIVERED, deliveredAt: 500_000n });
		const end = 500_000 + 86_400;
		expect(orderStatus(o, terms(), 'buyer', end - 1).label).toBe('Delivered');
		expect(orderStatus(o, terms(), 'seller', end).next).toBe('You can claim the payment now.');
	});
	it('a dispute flips from "arbiter decides" to "ready to split" at exactly disputedAt + disputeWindow', () => {
		const o = ord({ state: S.DISPUTED, disputedAt: 500_000n });
		const end = 500_000 + 3 * 86_400;
		expect(orderStatus(o, terms(), 'buyer', end - 1).label).toBe('In dispute');
		expect(orderStatus(o, terms(), 'buyer', end).label).toBe('In dispute, ready to split');
	});
});

describe('what reading the events costs', () => {
	it('one account lookup stays cheap a month after deployment (about 59,000 blocks a day)', async () => {
		let calls = 0;
		const client = {
			getBlockNumber: async () => 1_000_000n + 30n * 59_000n,
			getContractEvents: async () => {
				calls++;
				return [];
			}
		};
		await viemEscrowLogs(client as never, a(0xee), 1_000_000n).paidBy(a(0xcc));
		// a month of blocks is 177 sequential node requests for ONE scan; a sales lookup runs two scans
		expect(calls).toBeLessThan(50);
	});
});

describe('the deployment settings the code hash cannot cover (dev-2, with ESC-PAY-1)', () => {
	const pin = [RUNTIME_CODE_HASHES.LiroEscrow];
	it('the masked pin alone is not "the reviewed escrow": without the reviewed settings it fails closed', async () => {
		const e = liveEscrow({ profile: profileWith(pin), client: clientWith(deployedCode(0x11)) });
		await expect(e?.verifyIdentity()).rejects.toMatchObject({ code: 'NO_SETTINGS' });
		const partial = liveEscrow({
			profile: profileWith(pin),
			client: clientWith(deployedCode(0x11)),
			expectImmutables: { tokenAdmin: a(0x01) }
		});
		await expect(partial?.verifyIdentity()).rejects.toMatchObject({ code: 'NO_SETTINGS' });
	});
	it('a contract deployed with other settings than the reviewed ones is refused', async () => {
		for (const other of [
			{ ...SETTINGS, tokenAdmin: a(0x02) },
			{ ...SETTINGS, tokenDelay: 1n },
			{ ...SETTINGS, nativeQuantum: 7n }
		]) {
			const e = liveEscrow({
				profile: profileWith(pin),
				client: clientWith(deployedCode(0x11), other),
				expectImmutables: SETTINGS
			});
			await expect(e?.verifyIdentity()).rejects.toMatchObject({ code: 'WRONG_CODE' });
		}
	});
});

describe('the page runs in a browser, where there is no Buffer', () => {
	it("masks and hashes the code without Node's Buffer", () => {
		// a browser has no Buffer; the page must not rely on one (the tests run in Node, where it always exists)
		const code = deployedCode(0x11); // built with Node's Buffer, before it is taken away
		vi.stubGlobal('Buffer', undefined);
		try {
			expect(maskedCodeHash(code)).toBe(RUNTIME_CODE_HASHES.LiroEscrow);
		} finally {
			vi.unstubAllGlobals();
		}
	});
});
