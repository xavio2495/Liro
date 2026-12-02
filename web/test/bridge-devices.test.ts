import { v2 } from '@liro/envelope';
import { mldsa87 } from '@qorechain/pqc';
import { describe, expect, it } from 'vitest';
import { BridgeClient, BridgeError, NotYourBridge } from '../src/lib/bridge/client.ts';
import { b64u, unb64u } from '../src/lib/bridge/crypto.ts';
import { bridgeDouble, CODE, type Route } from './support/bridgeDouble.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const ADDRESS = `qor1${'q'.repeat(38)}`;
const accountKey = mldsa87.keygen();
const T0 = 1_800_000_000n;

/** What the signer would return, built with the envelope's own card code (the real signature, by a throwaway account key). */
const goodCard = (
	req: Record<string, unknown>,
	over: Partial<Parameters<typeof v2.signDeviceCard>[1]> = {}
) => {
	const caps = (req.capabilities as string[]).reduce(
		(n, c) =>
			n |
			(c === 'chat' ? v2.CAPS.chat : c === 'receipts' ? v2.CAPS.receipts : v2.CAPS.signManifest),
		0
	);
	const card = v2.signDeviceCard(accountKey.secretKey, {
		account: ADDRESS,
		deviceId: unb64u(req.deviceId, 16),
		sigAlg: req.sigAlg as 1 | 2,
		mlsSigKey: unb64u(req.mlsSigKey),
		receiptKey: unb64u(req.receiptKey),
		manifestKey: req.manifestKey ? unb64u(req.manifestKey) : new Uint8Array(0),
		caps,
		issuedAt: T0,
		expiresAt: T0 + 3600n,
		seq: 1n,
		displayName: (req.displayName as string) ?? '',
		...over
	});
	const bytes = v2.encodeDeviceCard(card);
	return { card: b64u(bytes), hash: v2.toHex(v2.deviceCardHash(bytes)) };
};

const request = (over: Record<string, unknown> = {}) => ({
	deviceId: b64u(rnd(16)),
	sigAlg: 2,
	mlsSigKey: b64u(mldsa87.keygen().publicKey),
	receiptKey: b64u(mldsa87.keygen().publicKey),
	capabilities: ['chat', 'receipts'],
	displayName: 'Laptop',
	...over
});
const asArgs = (r: Record<string, unknown>) => ({
	deviceId: unb64u(r.deviceId, 16),
	sigAlg: r.sigAlg as 1 | 2,
	mlsSigKey: unb64u(r.mlsSigKey),
	receiptKey: unb64u(r.receiptKey),
	...(r.manifestKey ? { manifestKey: unb64u(r.manifestKey) } : {}),
	capabilities: r.capabilities as Array<'chat' | 'receipts' | 'sign-manifest'>,
	displayName: r.displayName as string
});

async function paired(routes: Record<string, Route>) {
	const d = bridgeDouble({ address: ADDRESS, routes });
	const c = new BridgeClient({ base: 'http://127.0.0.1:7777', origin: d.origin, fetch: d.f });
	await c.pair(CODE);
	return { c, d };
}

describe('requests of one session go out one after another', () => {
	it('three calls fired together reach the bridge in order, none overlapping, with rising sequence numbers', async () => {
		const { c, d } = await paired({
			'/v2/slow': async () => {
				await new Promise((r) => setTimeout(r, 40));
				return { result: { n: 1 } };
			},
			'/v2/fast': () => ({ result: { n: 2 } })
		});
		const [a, b, z] = await Promise.all([
			c.call('/v2/slow'),
			c.call('/v2/fast'),
			c.call('/v2/fast')
		]);
		expect([a, b, z]).toEqual([{ n: 1 }, { n: 2 }, { n: 2 }]);
		expect(d.seen.map((s) => s.seq)).toEqual([1n, 2n, 3n]);
		expect(d.seen.every((s) => !s.overlapped)).toBe(true);
	});

	it('a failed call does not block or reorder the ones after it', async () => {
		const { c, d } = await paired({
			'/v2/boom': () => ({ status: 403, error: { code: 'CONFIRM_REFUSED', message: 'declined' } }),
			'/v2/ok': () => ({ result: { fine: true } })
		});
		const first = c.call('/v2/boom');
		const second = c.call('/v2/ok');
		await expect(first).rejects.toMatchObject({ code: 'CONFIRM_REFUSED', status: 403 });
		expect(await second).toEqual({ fine: true });
		expect(d.seen.map((s) => s.seq)).toEqual([1n, 2n]);
	});

	it('a call that is not answered in time ends with a timeout, and the next call still works', async () => {
		let hang = true;
		const { c } = await paired({
			'/v2/maybe': () => (hang ? new Promise(() => {}) : { result: { ok: 1 } })
		});
		// the double never answers: the page's own timer ends the wait
		const dead = new BridgeClient({
			base: 'http://127.0.0.1:7777',
			origin: 'https://app.example',
			fetch: ((_u: string, init: RequestInit) =>
				new Promise((_res, rej) =>
					init.signal?.addEventListener('abort', () => rej(new DOMException('t', 'TimeoutError')))
				)) as never
		});
		await expect(dead.status()).rejects.toBeInstanceOf(BridgeError);
		hang = false;
		expect(await c.call('/v2/maybe')).toEqual({ ok: 1 });
	});
});

describe('certify a device', () => {
	it('sends exactly what was asked, tells the page to wait for the terminal, and returns a card it has checked', async () => {
		let sent: Record<string, unknown> = {};
		const { c } = await paired({
			'/v2/certify-device': (b) => ((sent = b), { result: goodCard(b) })
		});
		const req = request();
		let waiting = 0;
		const r = await c.certifyDevice(asArgs(req), { onWaiting: () => waiting++ });
		expect(waiting).toBe(1);
		expect(Object.keys(sent).sort()).toEqual([
			'capabilities',
			'deviceId',
			'displayName',
			'mlsSigKey',
			'receiptKey',
			'sigAlg'
		]);
		expect(v2.decodeDeviceCard(r.card).displayName).toBe('Laptop');
		expect(r.hash).toMatch(/^[0-9a-f]{64}$/);
	});

	it('a device that signs documents needs its own manifest key; one that does not must not have one', async () => {
		const { c } = await paired({ '/v2/certify-device': (b) => ({ result: goodCard(b) }) });
		const mk = mldsa87.keygen().publicKey;
		const ok = request({ capabilities: ['sign-manifest'], manifestKey: b64u(mk) });
		expect((await c.certifyDevice(asArgs(ok))).card.length).toBeGreaterThan(0);
		await expect(
			c.certifyDevice(asArgs(request({ capabilities: ['sign-manifest'] })))
		).rejects.toMatchObject({ code: 'BAD_PARAMS' });
		await expect(c.certifyDevice({ ...asArgs(request()), manifestKey: mk })).rejects.toMatchObject({
			code: 'BAD_PARAMS'
		});
	});

	it('refuses a card for another device, other keys, other capabilities, another account, or a hash that is not its own', async () => {
		const cases: Array<[string, (b: Record<string, unknown>) => { card: string; hash: string }]> = [
			['another device', (b) => goodCard({ ...b, deviceId: b64u(rnd(16)) })],
			[
				'another receipt key',
				(b) => goodCard({ ...b, receiptKey: b64u(mldsa87.keygen().publicKey) })
			],
			[
				'another signing key',
				(b) => goodCard({ ...b, mlsSigKey: b64u(mldsa87.keygen().publicKey) })
			],
			[
				'more capabilities',
				(b) =>
					goodCard({
						...b,
						capabilities: ['chat', 'receipts', 'sign-manifest'],
						manifestKey: b64u(mldsa87.keygen().publicKey)
					})
			],
			['another account', (b) => goodCard(b, { account: `qor1${'p'.repeat(38)}` })],
			['a hash that is not the card’s', (b) => ({ ...goodCard(b), hash: '00'.repeat(32) })],
			['not a card at all', () => ({ card: b64u(rnd(300)), hash: '00'.repeat(32) })]
		];
		for (const [name, make] of cases) {
			const { c } = await paired({ '/v2/certify-device': (b) => ({ result: make(b) }) });
			await expect(c.certifyDevice(asArgs(request())), name).rejects.toBeInstanceOf(NotYourBridge);
		}
	});

	it('a refusal at the terminal, a locked signer and a rate limit come through as typed errors', async () => {
		for (const [status, code] of [
			[403, 'CONFIRM_REFUSED'],
			[409, 'LOCKED'],
			[429, 'RATE_LIMITED'],
			[400, 'CARD_INVALID']
		] as const) {
			const { c } = await paired({
				'/v2/certify-device': () => ({ status, error: { code, message: 'x' } })
			});
			await expect(c.certifyDevice(asArgs(request())), code).rejects.toMatchObject({
				code,
				status
			});
		}
	});
});

describe('sign a device list', () => {
	const cardBytes = (n: number) =>
		Array.from({ length: n }, (_, i) => unb64u(goodCard(request({ displayName: `d${i}` })).card));
	const listFor = (
		cards: Uint8Array[],
		seq: bigint,
		over: Partial<Parameters<typeof v2.signDeviceList>[1]> = {}
	) =>
		v2.encodeDeviceList(
			v2.signDeviceList(accountKey.secretKey, {
				account: ADDRESS,
				seq,
				issuedAt: T0,
				validUntil: T0 + 3600n,
				cards: cards.map((c) => v2.deviceCardHash(c)).sort((a, b) => Buffer.compare(a, b)),
				...over
			})
		);

	it('sends the cards and the sequence number, and returns a list covering exactly those cards', async () => {
		const cards = cardBytes(3);
		let sent: Record<string, unknown> = {};
		const { c } = await paired({
			'/v2/sign-device-list': (b) => ((sent = b), { result: { list: b64u(listFor(cards, 4n)) } })
		});
		const list = await c.signDeviceList({ seq: 4n, cards });
		expect(sent.seq).toBe('4');
		expect((sent.cards as string[]).length).toBe(3);
		expect(v2.decodeDeviceList(list).cards.length).toBe(3);
	});

	it('refuses a list with a card missing or added, another sequence number, or another account', async () => {
		const cards = cardBytes(3);
		const extra = cardBytes(1);
		const make: Array<[string, () => Uint8Array]> = [
			['a card missing', () => listFor(cards.slice(0, 2), 4n)],
			['a card added', () => listFor([...cards, ...extra], 4n)],
			['another sequence number', () => listFor(cards, 9n)],
			['another account', () => listFor(cards, 4n, { account: `qor1${'p'.repeat(38)}` })],
			['not a list', () => rnd(200)]
		];
		for (const [name, f] of make) {
			const { c } = await paired({
				'/v2/sign-device-list': () => ({ result: { list: b64u(f()) } })
			});
			await expect(c.signDeviceList({ seq: 4n, cards }), name).rejects.toBeInstanceOf(
				NotYourBridge
			);
		}
	});
});
