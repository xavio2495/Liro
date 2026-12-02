import { liroKeyStatusAbi, liroRoomsAbi } from '@liro/abi';
import { v2 } from '@liro/envelope';
import {
	createPublicClient,
	custom,
	decodeFunctionData,
	encodeFunctionResult,
	type Hex,
	hexToBytes
} from 'viem';
import { describe, expect, it } from 'vitest';
import { FakeChain, FLAG, ROLE } from '../src/lib/chain/fake.ts';
import { viemAccountViews, viemRoomsViews } from '../src/lib/chain/viem.ts';
import { readerFromViews } from '../src/lib/chain/views.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const ROOMS = '0x1111111111111111111111111111111111111111' as Hex;
const KEYS = '0x2222222222222222222222222222222222222222' as Hex;
const bytes = (h: unknown) => hexToBytes(h as Hex);
const hx = (b: Uint8Array) =>
	`0x${Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')}` as Hex;

/** A node that answers eth_call from a FakeChain, decoding the call with the contract's ABI and encoding the answer with it. */
function node(chain: FakeChain) {
	const calls: string[] = [];
	const request = async ({ method, params }: { method: string; params?: unknown[] }) => {
		if (method === 'eth_chainId') return '0x2648'; // 9800
		if (method !== 'eth_call') throw new Error(`unexpected ${method}`);
		const { to, data } = (params as [{ to: string; data: Hex }])[0] as { to: string; data: Hex };
		if (to.toLowerCase() === ROOMS) {
			const { functionName, args } = decodeFunctionData({ abi: liroRoomsAbi, data });
			calls.push(functionName);
			const a = args as readonly unknown[];
			const r = async () => {
				switch (functionName) {
					case 'getRoom': {
						const v = await chain.getRoom(bytes(a[0]));
						return [hx(v.admin), v.delay, v.flags, hx(v.migratedTo), hx(v.migratedRoomId)];
					}
					case 'roleIntervalOf': {
						const v = await chain.roleIntervalOf(bytes(a[0]), bytes(a[1]));
						return [
							v.mask,
							v.uploaderGrantedAt,
							v.uploaderRevokedAt,
							v.compromisedSince,
							v.regranted
						];
					}
					case 'getDocument': {
						const v = await chain.getDocument(bytes(a[0]), bytes(a[1]));
						return [
							hx(v.manifestHash),
							v.epoch,
							v.formatVersion,
							v.status,
							v.anchoredAt,
							v.anchoredBlock,
							v.registeredAt,
							v.registeredBlock
						];
					}
					case 'anchorAt': {
						const v = await chain.anchorAt(bytes(a[0]), bytes(a[1]), a[2] as bigint);
						return [hx(v.manifestHash), v.anchoredAt, v.anchoredBlock, v.status];
					}
					case 'logHeadOf': {
						const v = await chain.logHeadOf(bytes(a[0]));
						return [hx(v.head), v.count];
					}
					default:
						throw new Error(`unexpected ${functionName}`);
				}
			};
			return encodeFunctionResult({ abi: liroRoomsAbi, functionName, result: await r() } as never);
		}
		const { functionName, args } = decodeFunctionData({ abi: liroKeyStatusAbi, data });
		calls.push(`KeyStatus.${functionName}`);
		if (functionName !== 'cardsNotBefore') throw new Error('unexpected');
		return encodeFunctionResult({
			abi: liroKeyStatusAbi,
			functionName,
			result: await chain.cardsNotBefore(bytes((args as readonly unknown[])[0]))
		} as never);
	};
	return { client: createPublicClient({ transport: custom({ request }) as never }), calls };
}

describe('the viem views against the contract ABI', () => {
	it('the verifier reads a document through them exactly as it does through the fake chain', async () => {
		const chain = new FakeChain({ start: 1_800_000_000n });
		const admin = rnd(20);
		const up = rnd(20);
		const roomId = chain.createRoom(admin, rnd(32), { admin, uploaders: [up] });
		const m = rnd(32);
		const docId = v2.docIdEpoch0(roomId, m);
		chain.anchor(up, {
			roomId,
			docId,
			epoch: 0n,
			manifestHash: m,
			prevManifestHash: new Uint8Array(32),
			formatVersion: 2
		});
		chain.raiseCardsNotBefore(up, 777n);

		const { client, calls } = node(chain);
		const real = readerFromViews(
			viemRoomsViews(client, ROOMS),
			viemAccountViews(client, { keyStatus: KEYS })
		);
		const fake = readerFromViews(chain, chain);

		expect(await real.room(roomId)).toEqual(await fake.room(roomId));
		expect(await real.room(rnd(32))).toBeNull();
		const rd = await real.getDocument(roomId, docId);
		expect(rd).toEqual(await fake.getDocument(roomId, docId));
		expect(rd?.epoch).toBe(0n);
		expect(await real.getDocument(roomId, rnd(32))).toBeNull();
		expect(await real.anchorAt?.(roomId, docId, 0n)).toEqual(
			await fake.anchorAt?.(roomId, docId, 0n)
		);
		expect(await real.uploaderInterval?.(roomId, up)).toEqual(
			await fake.uploaderInterval?.(roomId, up)
		);
		expect(await real.uploaderInterval?.(roomId, rnd(20))).toBeNull();
		expect(await real.cardsNotBefore?.(up)).toBe(777n);
		expect(new Set(calls)).toEqual(
			new Set(['getRoom', 'getDocument', 'anchorAt', 'roleIntervalOf', 'KeyStatus.cardsNotBefore'])
		);
	});

	it('role, flag and log-head views round trip too', async () => {
		const chain = new FakeChain({ start: 1_800_000_000n });
		const admin = rnd(20);
		const roomId = chain.createRoom(admin, rnd(32), {
			admin,
			flags: FLAG.anonDrop,
			relayers: [rnd(20)]
		});
		const guard = rnd(20);
		chain.grantRole(admin, roomId, guard, ROLE.grantor);
		const { client } = node(chain);
		const views = viemRoomsViews(client, ROOMS);
		expect((await views.getRoom(roomId)).flags).toBe(FLAG.anonDrop);
		expect(await views.roleIntervalOf(roomId, guard)).toMatchObject({
			mask: ROLE.grantor,
			uploaderGrantedAt: 0n
		});
		const head = await views.logHeadOf(roomId);
		expect(head.count).toBe((await chain.logHeadOf(roomId)).count);
		expect(Array.from(head.head)).toEqual(Array.from((await chain.logHeadOf(roomId)).head));
	});

	it('refuses ids and accounts of the wrong length before sending anything', async () => {
		const { client, calls } = node(new FakeChain());
		const views = viemRoomsViews(client, ROOMS);
		await expect(views.getRoom(new Uint8Array(31))).rejects.toThrow();
		await expect(views.roleIntervalOf(rnd(32), new Uint8Array(19))).rejects.toThrow();
		expect(calls).toEqual([]);
	});
});

describe('the account views over the REST registry', () => {
	const bech = () => 'qor1testaccount';
	const kemJson = (pk: Uint8Array, h: string | number) => ({
		found: true,
		key: { public_key: btoa(String.fromCharCode(...pk)), registered_height: h }
	});
	const views = (answers: Record<string, { status?: number; body: unknown }>) => {
		const urls: string[] = [];
		const f = (async (u: string) => {
			urls.push(u);
			const a = Object.entries(answers).find(([k]) => u.includes(k))?.[1];
			return new Response(JSON.stringify(a?.body ?? {}), { status: a?.status ?? (a ? 200 : 404) });
		}) as unknown as typeof fetch;
		return {
			v: viemAccountViews(node(new FakeChain()).client, {
				rest: 'https://rest.example/',
				fetch: f,
				bech32: bech
			}),
			urls
		};
	};

	it('reads the registered KEM key and the height it was registered at (a string, as the live registry sends it)', async () => {
		const pk = rnd(1568);
		const { v, urls } = views({ '/pqc/v1/kem/': { body: kemJson(pk, '11102423') } });
		const k = await v.kemKeyOf?.(rnd(20));
		expect(k?.registeredHeight).toBe(11102423n);
		expect(Array.from(k?.publicKey ?? [])).toEqual(Array.from(pk));
		expect(urls[0]).toBe('https://rest.example/qorechain/pqc/v1/kem/qor1testaccount');
	});

	it('an account with no key is null; a malformed answer, a short key and an error status are errors, never a guess', async () => {
		expect(
			await views({ '/pqc/v1/kem/': { body: { found: false } } }).v.kemKeyOf?.(rnd(20))
		).toBeNull();
		await expect(views({ '/pqc/v1/kem/': { body: {} } }).v.kemKeyOf?.(rnd(20))).rejects.toThrow();
		await expect(
			views({ '/pqc/v1/kem/': { body: kemJson(rnd(100), 5) } }).v.kemKeyOf?.(rnd(20))
		).rejects.toThrow();
		await expect(
			views({ '/pqc/v1/kem/': { status: 500, body: {} } }).v.kemKeyOf?.(rnd(20))
		).rejects.toThrow();
	});

	it('a rotation is confirmed only for a successful transaction at the claimed height', async () => {
		const tx = rnd(32);
		const ok = (height: string, code = 0) =>
			views({ '/cosmos/tx/v1beta1/txs/': { body: { tx_response: { height, code } } } }).v;
		const c = { account: 'qor1x', rotationTxHash: tx, rotationHeight: 500n };
		expect(await ok('500').rotationConfirmed?.(c)).toBe('confirmed');
		expect(await ok('501').rotationConfirmed?.(c)).toBe('not-confirmed');
		expect(await ok('500', 5).rotationConfirmed?.(c)).toBe('not-confirmed');
		// not found: the node cannot say either way
		expect(await views({}).v.rotationConfirmed?.(c)).toBe('unverifiable');
	});

	it('leaves out what it was not given the means to read', () => {
		const v = viemAccountViews(node(new FakeChain()).client, {});
		expect(Object.keys(v)).toEqual([]);
	});
});
