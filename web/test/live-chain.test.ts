import { evmToQorAddress, PROFILES } from '@liro/envelope';
import { deriveLinkSecretTestProfile } from '@liro/envelope/testing';
import { hexToBytes } from 'viem';
import { DownloadFlow, verdictOf } from '../src/lib/download/model.ts';
import { realDocSource } from '../src/lib/download/realSource.ts';
import { send, world } from './support/world.ts';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { LiveChainError, liveChain } from '../src/lib/chain/live.ts';

const dep = PROFILES.diana.deployments.v2;
if (!dep) throw new Error('the diana profile has no V2 deployment');

// a read client double: the chain id, the code at an address, and what readContract answers
function client(over: { chainId?: number; code?: string; read?: (name: string) => unknown } = {}) {
	const calls: string[] = [];
	const c = {
		calls,
		getChainId: async () => over.chainId ?? 9800,
		getCode: async () => over.code ?? '0x6001',
		readContract: async (a: { functionName: string }) => {
			calls.push(a.functionName);
			return (over.read ?? (() => undefined))(a.functionName);
		}
	};
	return c;
}
// a code whose keccak256 is the pinned hash cannot be made up, so the identity check's acceptance is proved by the live probe
// (LIRO_LIVE=1) and its refusals here

describe('the live chain from the profile', () => {
	it('has none while the profile has no V2 deployment, and has the diana addresses once it does', () => {
		expect(
			liveChain({ profile: { ...PROFILES.diana, deployments: { v1: null, v2: null } } })
		).toBeNull();
		const live = liveChain({ client: client() as never });
		expect(live?.rooms).toBe(dep.rooms.address);
		expect(live?.keyStatus).toBe(dep.keyStatus.address);
		expect(live?.deployBlock).toBe(BigInt(dep.deployBlock));
	});

	it('refuses an RPC that is another chain, an address with no code, and code that is not the pinned LiroRooms', async () => {
		const code = async (c: ReturnType<typeof client>) => {
			try {
				await liveChain({ client: c as never })?.verifyIdentity();
				return 'accepted';
			} catch (e) {
				return e instanceof LiveChainError ? `${e.code}` : String(e);
			}
		};
		expect(await code(client({ chainId: 9801 }))).toBe('WRONG_CHAIN');
		expect(await code(client({ code: '0x' }))).toBe('WRONG_CODE');
		expect(await code(client({ code: '0x6001600155' }))).toBe('WRONG_CODE');
		// the right chain but a transport failure is an error, not an acceptance
		const down = client();
		down.getChainId = async () => {
			throw new Error('network down');
		};
		expect(await code(down)).toMatch(/network down/);
	});

	it('does not cache a failed identity check, so the next call asks again', async () => {
		let n = 0;
		const c = client();
		c.getChainId = async () => {
			n++;
			return n === 1 ? 9801 : 9800;
		};
		const live = liveChain({ client: c as never }) as NonNullable<ReturnType<typeof liveChain>>;
		await expect(live.verifyIdentity()).rejects.toMatchObject({ code: 'WRONG_CHAIN' });
		await expect(live.verifyIdentity()).rejects.toMatchObject({ code: 'WRONG_CODE' }); // asked again: now the chain is right, the code is not
		expect(n).toBe(2);
	});

	it('an empty contract reads as "no such room, no such document" through the verifier reader', async () => {
		const zero32 = `0x${'00'.repeat(32)}`;
		const zero20 = `0x${'00'.repeat(20)}`;
		const read = (name: string) => {
			switch (name) {
				case 'getRoom':
					return [zero20, 0n, 0, zero20, zero32];
				case 'getDocument':
					return [zero32, 0n, 0, 0, 0n, 0n, 0n, 0n];
				case 'anchorAt':
					return [zero32, 0n, 0n, 0];
				case 'roleIntervalOf':
					return [0, 0n, 0n, 0n, false];
				case 'logHeadOf':
					return [zero32, 0n];
				default:
					return undefined;
			}
		};
		const live = liveChain({ client: client({ read }) as never }) as NonNullable<
			ReturnType<typeof liveChain>
		>;
		const room = new Uint8Array(32).fill(7);
		const doc = new Uint8Array(32).fill(9);
		expect((await live.views.getRoom(room)).admin.every((b) => b === 0)).toBe(true);
		// the verifier's reader turns the zero answers into "not found"
		const { readerFromViews } = await import('../src/lib/chain/views.ts');
		const reader = readerFromViews(live.views, live.account);
		expect(await reader.room(room)).toBeNull();
		expect(await reader.getDocument(room, doc)).toBeNull();
	});

	it('resolves a signer key by kind: an anonymous key from its reference, a device is left to its card, an account from the registry', async () => {
		const pk = new Uint8Array(2592).fill(3);
		const acct = evmToQorAddress(`0x${'11'.repeat(20)}`);
		const missing = evmToQorAddress(`0x${'22'.repeat(20)}`);
		const asked: string[] = [];
		const live = liveChain({
			client: client() as never,
			fetch: (async (url: string) => {
				asked.push(String(url));
				if (String(url).includes('node_info'))
					return Response.json({ default_node_info: { network: 'qorechain-diana' } });
				if (String(url).includes(`/pqc/v1/account/${acct}`))
					return Response.json({
						found: true,
						account: { public_key: btoa(String.fromCharCode(...pk)) }
					});
				return Response.json({ found: false });
			}) as never
		}) as NonNullable<ReturnType<typeof liveChain>>;
		expect(await live.keys.resolve({ kind: 3, publicKey: pk })).toBe(pk);
		expect(await live.keys.resolve({ kind: 2, account: acct } as never)).toBeNull();
		expect(asked).toEqual([]); // neither of those asked the network
		expect(Array.from((await live.keys.resolve({ kind: 1, account: acct })) ?? [])).toEqual(
			Array.from(pk)
		);
		expect(await live.keys.resolve({ kind: 1, account: missing })).toBeNull();
		expect(Array.from(live.keys.account20(acct))).toEqual(Array(20).fill(0x11));
	});
});

const OWNER = 'qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt';
const fixture = (name: string) =>
	JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures', name), 'utf8')) as {
		found: boolean;
		account?: { public_key: string; created_at_height: string };
		key?: { public_key: string; registered_height: string };
	};
const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

describe('the registry, with the real answers for the demo owner on diana (fixtures)', () => {
	const acct = fixture('pqc-account-diana-owner.json');
	const kem = fixture('pqc-kem-diana-owner.json');
	const served = (url: string) => {
		if (url.includes('node_info'))
			return Response.json({ default_node_info: { network: 'qorechain-diana' } });
		if (url.endsWith(`/qorechain/pqc/v1/account/${OWNER}`)) return Response.json(acct);
		if (url.endsWith(`/qorechain/pqc/v1/kem/${OWNER}`)) return Response.json(kem);
		return Response.json({ found: false });
	};
	const live = () =>
		liveChain({
			client: client() as never,
			fetch: (async (u: string) => served(String(u))) as never
		}) as NonNullable<ReturnType<typeof liveChain>>;

	it('has the shapes the page relies on', () => {
		expect(acct.found).toBe(true);
		expect(b64((acct.account as { public_key: string }).public_key).length).toBe(2592);
		expect(typeof (acct.account as { created_at_height: unknown }).created_at_height).toBe(
			'string'
		); // a STRING
		expect(b64((kem.key as { public_key: string }).public_key).length).toBe(1568);
		expect(typeof (kem.key as { registered_height: unknown }).registered_height).toBe('string');
	});

	it('resolves the owner as an account signer, with the registered ML-DSA key', async () => {
		const key = await live().keys.resolve({ kind: 1, account: OWNER });
		expect(Array.from(key ?? [])).toEqual(
			Array.from(b64((acct.account as { public_key: string }).public_key))
		);
	});

	it('reads the KEM key of the owner and the height it was registered at', async () => {
		const l = live();
		const a20 = l.keys.account20(OWNER);
		const got = await l.account.kemKeyOf?.(a20);
		expect(got?.publicKey.length).toBe(1568);
		expect(Array.from(got?.publicKey ?? [])).toEqual(
			Array.from(b64((kem.key as { public_key: string }).public_key))
		);
		expect(got?.registeredHeight).toBe(
			BigInt((kem.key as { registered_height: string }).registered_height)
		);
	});

	it('an account the registry does not know is "no key", not an error', async () => {
		const l = live();
		const other = evmToQorAddress(`0x${'33'.repeat(20)}`);
		expect(await l.keys.resolve({ kind: 1, account: other })).toBeNull();
		expect(await l.account.kemKeyOf?.(l.keys.account20(other))).toBeNull();
	});

	it('refuses a gateway that is not diana, and a key of the wrong size', async () => {
		const wrongNet = liveChain({
			client: client() as never,
			fetch: (async (u: string) =>
				String(u).includes('node_info')
					? Response.json({ default_node_info: { network: 'qorechain-vladi' } })
					: Response.json(acct)) as never
		}) as NonNullable<ReturnType<typeof liveChain>>;
		await expect(wrongNet.keys.resolve({ kind: 1, account: OWNER })).rejects.toThrow(
			/not qorechain-diana/
		);
		const short = liveChain({
			client: client() as never,
			fetch: (async (u: string) =>
				String(u).includes('node_info')
					? Response.json({ default_node_info: { network: 'qorechain-diana' } })
					: Response.json({ found: true, account: { public_key: btoa('short') } })) as never
		}) as NonNullable<ReturnType<typeof liveChain>>;
		await expect(short.keys.resolve({ kind: 1, account: OWNER })).rejects.toThrow(/2592/);
	});
});

// A read-only probe of the real chain: eth_call and eth_getCode only, never a transaction. Run it by hand:
//   LIRO_LIVE=1 npx vitest run web/test/live-chain.test.ts
describe.skipIf(!process.env.LIRO_LIVE)('the real diana deployment (read-only)', () => {
	it('is the reviewed LiroRooms on the right chain, and an unknown room is "not found"', async () => {
		const live = liveChain() as NonNullable<ReturnType<typeof liveChain>>;
		const id = await live.verifyIdentity();
		expect(dep.rooms.codeHashes.map((h) => h.toLowerCase())).toContain(id.codeHash.toLowerCase());
		const ctx = await live.verifyContext();
		const room = new Uint8Array(32).fill(0x42);
		expect(await ctx.reader.room(room)).toBeNull();
		expect(await ctx.reader.getDocument(room, new Uint8Array(32).fill(1))).toBeNull();
		const head = await live.views.logHeadOf(room);
		expect(head.count).toBe(0n);
		const role = await live.views.roleIntervalOf(room, new Uint8Array(20).fill(5));
		expect(role.mask).toBe(0);
		// the card watermark of an account the chain has never heard of
		expect(await live.account.cardsNotBefore?.(new Uint8Array(20).fill(5))).toBe(0n);
	}, 60_000);

	it('a link sealed for the real contract but anchored nowhere on the real chain does not verify as authentic (/d/ on the real chain)', async () => {
		const live = liveChain() as NonNullable<ReturnType<typeof liveChain>>;
		const w = world();
		// the document is sealed for the real contract's address and anchored only on the in-memory chain
		Object.assign(w.ctx, { contract: hexToBytes(live.rooms) });
		const s = await send(w, [{ name: 'hello.txt', body: 'not on the real chain' }]);
		const c = await live.verifyContext();
		const source = realDocSource({
			gateway: w.gateway,
			reader: c.reader,
			keys: c.keys,
			expected: c.expected,
			contract: c.contract,
			deriveSecret: deriveLinkSecretTestProfile
		});
		const f = new DownloadFlow(source, s.docId, s.fragment);
		await f.open();
		const view = f.state.view as NonNullable<typeof f.state.view>;
		console.log(
			'LIVE VERDICT',
			verdictOf(view),
			JSON.stringify(view, (_k, v) => (typeof v === 'bigint' ? String(v) : v)).slice(0, 700)
		);
		expect(verdictOf(view)).not.toBe('authentic');
		// the real chain answered: the contract is the pinned one, and it has no such room
		const proof =
			(view as { proof?: Array<{ title: string; status: string; detail: string }> }).proof ?? [];
		expect(proof.find((r) => /pinned one/.test(r.title))?.status).toBe('pass');
		expect(proof.find((r) => /room exists/i.test(r.title))).toMatchObject({
			status: 'fail',
			detail: 'the contract has no such room'
		});
		expect(f.state.phase).not.toBe('ready');
	}, 120_000);

	it('the registry on diana still answers the demo owner as the fixtures say', async () => {
		const live = liveChain() as NonNullable<ReturnType<typeof liveChain>>;
		const key = await live.keys.resolve({ kind: 1, account: OWNER });
		const want = b64(
			(fixture('pqc-account-diana-owner.json').account as { public_key: string }).public_key
		);
		expect(Array.from(key ?? [])).toEqual(Array.from(want));
		const kem = await live.account.kemKeyOf?.(live.keys.account20(OWNER));
		expect(kem?.publicKey.length).toBe(1568);
		expect(kem?.registeredHeight).toBe(11102423n);
	}, 60_000);
});
