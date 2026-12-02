import { readFileSync } from 'node:fs';
import { sealKeysFromSeed } from '@qorechain/qoreseal';
import { describe, expect, it } from 'vitest';
import {
	b64u,
	equalCt,
	openField,
	requestMac,
	responseMac,
	sealField,
	unb64u,
	aadRequest,
	aadResponse
} from '../src/lib/bridge/crypto.ts';
import {
	BadCode,
	normaliseCode,
	pairKey,
	pageProof,
	bridgeProof,
	sessionKeyOf
} from '../src/lib/bridge/transcript.ts';
import {
	BridgeClient,
	BridgeError,
	bridgeUnreachable,
	NotYourBridge,
	pageBegin,
	pageFinish
} from '../src/lib/bridge/client.ts';
// the signer's own code: the page must produce the bytes the bridge expects, and read the bytes it produces
import * as sc from '../../packages/signer/src/bridge/crypto.ts';
import * as st from '../../packages/signer/src/bridge/transcript.ts';

const V = JSON.parse(
	readFileSync(
		new URL('../../packages/signer/test/vectors/bridge-pairing.json', import.meta.url),
		'utf8'
	)
);
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const fill = (n: number, v: number) => new Uint8Array(n).fill(v);
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

describe('the signer’s known-answer pairing vectors, reproduced by the page byte for byte', () => {
	const seal = sealKeysFromSeed(fill(32, 3));
	const np = fill(32, 1);
	const nb = unb64u(V.Nb, 32);
	const start = { np, body: { Np: b64u(np) } };
	const startReply = {
		pairingId: V.pairingId,
		Nb: V.Nb,
		pk: b64u(seal.mlkemPublicKey),
		bridgeId: V.bridgeId
	};

	it('the ML-KEM key, Np and Nb are the ones the vectors name', () => {
		expect(b64u(np)).toBe(V.Np);
		expect(b64u(fill(32, 2))).toBe(V.Nb);
		expect(b64u(fill(32, 3))).toBe(V.kemSeed);
	});

	it('ct, proofP, sessionKey and proofB', () => {
		const fin = pageFinish(V.origin, start, startReply, V.code, fill(32, 4));
		expect(fin.body.ct).toBe(V.ct);
		expect(fin.body.proofP).toBe(V.proofP);
		const { sessionKey, reply } = fin.verify({
			sessionId: V.sessionId,
			expiresAt: V.expiresAt,
			network: V.network,
			address: V.address,
			bridgeId: V.bridgeId,
			proofB: V.proofB
		});
		expect(b64u(sessionKey)).toBe(V.sessionKey);
		expect(reply.address).toBe(V.address);
	});

	it('every field of the reply is covered: changing any one of them is "not your bridge"', () => {
		const good = {
			sessionId: V.sessionId,
			expiresAt: V.expiresAt,
			network: V.network,
			address: V.address,
			bridgeId: V.bridgeId,
			proofB: V.proofB
		};
		const variants: Array<Partial<typeof good>> = [
			{ sessionId: 'other' },
			{ expiresAt: '44201' },
			{ network: 'vladi' },
			{ address: 'qor1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqp' },
			{ bridgeId: 'bridge-2' },
			{ proofB: b64u(rnd(32)) },
			{ proofB: 'x' },
			{ expiresAt: 'not a number' }
		];
		for (const v of variants) {
			const fin = pageFinish(V.origin, start, startReply, V.code, fill(32, 4));
			expect(() => fin.verify({ ...good, ...v }), JSON.stringify(v)).toThrow(NotYourBridge);
		}
	});

	it('a typed code with another word, another origin or another key gives a proof that does not match', () => {
		const other = 'abandon ability able about above absent absorb absurd';
		expect(pageFinish(V.origin, start, startReply, other, fill(32, 4)).body.proofP).not.toBe(
			V.proofP
		);
		expect(
			pageFinish('https://evil.example', start, startReply, V.code, fill(32, 4)).body.proofP
		).not.toBe(V.proofP);
		// the same code typed with capitals and extra spaces is the same code
		expect(
			pageFinish(
				V.origin,
				start,
				startReply,
				'  Abandon  ABILITY able\tabout above absent absorb abstract ',
				fill(32, 4)
			).body.proofP
		).toBe(V.proofP);
		void nb;
	});
});

describe('the page and the signer agree on every function, for random inputs', () => {
	it('transcript functions', () => {
		for (let i = 0; i < 5; i++) {
			const np = rnd(32);
			const nb = rnd(32);
			const pk = rnd(1568);
			const ct = rnd(1568);
			const ss = rnd(32);
			const code = V.code;
			const k0 = pairKey(code, np, nb, pk, 'https://a.example');
			expect(equalCt(k0, st.pairKey(code, np, nb, pk, 'https://a.example'))).toBe(true);
			const pp = pageProof(k0, ct, np, nb);
			expect(equalCt(pp, st.pageProof(k0, ct, np, nb))).toBe(true);
			const sk = sessionKeyOf(k0, ss, ct, np, nb);
			expect(equalCt(sk, st.sessionKeyOf(k0, ss, ct, np, nb))).toBe(true);
			const reply = {
				sessionId: `s${i}`,
				expiresAt: BigInt(1000 + i),
				network: 'diana',
				address: `qor1${i}`,
				bridgeId: 'b'
			};
			expect(
				equalCt(bridgeProof(sk, reply, pp, np, nb), st.bridgeProof(sk, reply, pp, np, nb))
			).toBe(true);
		}
	});

	it('request and response MACs', () => {
		for (let i = 0; i < 5; i++) {
			const key = rnd(32);
			const facts = {
				method: 'POST',
				path: '/v2/identity',
				seq: BigInt(i + 1),
				body: rnd(i * 7),
				origin: 'https://a.example'
			};
			const mac = requestMac(key, facts);
			expect(equalCt(mac, sc.requestMac(key, facts))).toBe(true);
			const body = rnd(40);
			expect(
				equalCt(responseMac(key, mac, 200 + i, body), sc.responseMac(key, mac, 200 + i, body))
			).toBe(true);
		}
	});

	it('sealed fields open each way (random nonce in front, a key per direction and sequence number)', async () => {
		const key = rnd(32);
		const mac = rnd(32);
		const pt = new TextEncoder().encode('a secret field');
		const fromPage = await sealField(key, 'c2s', 7n, aadRequest('/v2/x', 7n, 'sid'), pt);
		expect(
			Array.from(sc.openField(key, 'c2s', 7n, sc.aadRequest('/v2/x', 7n, 'sid'), fromPage))
		).toEqual(Array.from(pt));
		const fromSigner = sc.sealField(key, 's2c', 9n, sc.aadResponse('/v2/x', 9n, mac), pt);
		expect(
			Array.from(await openField(key, 's2c', 9n, aadResponse('/v2/x', 9n, mac), fromSigner))
		).toEqual(Array.from(pt));
		// a different sequence number, path or direction does not open
		await expect(
			openField(key, 's2c', 10n, aadResponse('/v2/x', 10n, mac), fromSigner)
		).rejects.toThrow();
		await expect(
			openField(key, 'c2s', 9n, aadResponse('/v2/x', 9n, mac), fromSigner)
		).rejects.toThrow();
		await expect(
			openField(key, 's2c', 9n, aadResponse('/v2/y', 9n, mac), fromSigner)
		).rejects.toThrow();
	});

	it('code normalisation accepts what the signer accepts and refuses what it refuses', () => {
		const good = [
			'abandon ability able about above absent absorb abstract',
			' ABANDON ability able about above absent absorb abstract'
		];
		for (const c of good) expect(normaliseCode(c)).toBe(st.normaliseCode(c));
		for (const c of [
			'',
			'abandon',
			'abandon ability able about above absent absorb',
			'abandon ability able about above absent absorb notaword',
			'a b c d e f g h'
		]) {
			expect(() => normaliseCode(c), c).toThrow(BadCode);
			expect(() => st.normaliseCode(c)).toThrow();
		}
	});
});

describe('the client, against a bridge that follows the same transcript', () => {
	/** A bridge double built from the signer's own transcript functions: it checks what the page sent and signs what it answers. */
	function fakeBridge(opts: { badRmac?: boolean; noRmac?: boolean; origin?: string } = {}) {
		const seen: Array<{ path: string; headers: Record<string, string>; body: string }> = [];
		const seal = sealKeysFromSeed(rnd(32));
		const nb = rnd(32);
		let np: Uint8Array = new Uint8Array(0);
		let sessionKey: Uint8Array | null = null;
		let lastSeq = 0n;
		const origin = opts.origin ?? 'https://app.example';
		const json = (status: number, body: unknown, rmac?: Uint8Array) =>
			new Response(JSON.stringify(body), {
				status,
				headers: rmac ? { 'x-liro-rmac': b64u(rmac) } : {}
			});
		const f = (async (url: string, init: RequestInit) => {
			const path = new URL(url).pathname;
			const headers = Object.fromEntries(
				Object.entries((init.headers ?? {}) as Record<string, string>).map(([k, v]) => [
					k.toLowerCase(),
					v
				])
			);
			const bodyBytes = init.body ? new Uint8Array(init.body as Uint8Array) : new Uint8Array(0);
			seen.push({ path, headers, body: new TextDecoder().decode(bodyBytes) });
			if (headers['x-liro-bridge'] !== '2')
				return json(400, { ok: false, error: { code: 'BAD_REQUEST' } });
			if (path === '/v2/status')
				return json(200, { ok: true, result: { version: 'x', locked: false, paired: false } });
			if (path === '/v2/pair/start') {
				np = unb64u(JSON.parse(new TextDecoder().decode(bodyBytes)).Np, 32);
				return json(200, {
					ok: true,
					result: {
						pairingId: 'p1',
						Nb: b64u(nb),
						pk: b64u(seal.mlkemPublicKey),
						bridgeId: 'bridge-9'
					}
				});
			}
			if (path === '/v2/pair/finish') {
				const b = JSON.parse(new TextDecoder().decode(bodyBytes));
				const ct = unb64u(b.ct, 1568);
				const k0 = st.pairKey(V.code, np, nb, seal.mlkemPublicKey, origin);
				if (!sc.equalCt(st.pageProof(k0, ct, np, nb), unb64u(b.proofP, 32)))
					return json(403, { ok: false, error: { code: 'BAD_PROOF', message: 'no' } });
				const { mlkemDecapsulate } = await import('@qorechain/qoreseal');
				const ss = mlkemDecapsulate(seal.mlkemSecretKey, ct);
				sessionKey = st.sessionKeyOf(k0, ss, ct, np, nb);
				const reply = {
					sessionId: 'sess-1',
					expiresAt: 99999n,
					network: 'diana',
					address: 'qor1abc',
					bridgeId: 'bridge-9'
				};
				return json(200, {
					ok: true,
					result: {
						...reply,
						expiresAt: '99999',
						proofB: b64u(st.bridgeProof(sessionKey, reply, unb64u(b.proofP, 32), np, nb))
					}
				});
			}
			// authenticated
			const key = sessionKey as Uint8Array;
			const seq = BigInt(headers['x-liro-seq'] ?? '0');
			const mac = sc.requestMac(key, {
				method: init.method as string,
				path,
				seq,
				body: bodyBytes,
				origin
			});
			if (
				!sc.equalCt(mac, unb64u(headers['x-liro-mac'], 32)) ||
				seq <= lastSeq ||
				headers['x-liro-session'] !== 'sess-1'
			)
				return json(401, { ok: false, error: { code: 'BAD_TOKEN', message: 'no' } });
			lastSeq = seq;
			const answer =
				path === '/v2/identity'
					? { ok: true, result: { address: 'qor1abc' } }
					: { ok: true, result: { ended: true } };
			const bytes = new TextEncoder().encode(JSON.stringify(answer));
			if (opts.noRmac) return new Response(bytes, { status: 200 });
			const rm = sc.responseMac(key, mac, 200, bytes);
			if (opts.badRmac) rm[0] = (rm[0] as number) ^ 1;
			return new Response(bytes, { status: 200, headers: { 'x-liro-rmac': b64u(rm) } });
		}) as unknown as typeof fetch;
		return { f, seen, origin };
	}
	const mk = (b: ReturnType<typeof fakeBridge>) =>
		new BridgeClient({ base: 'http://127.0.0.1:7777', origin: b.origin, fetch: b.f });

	it('pairs, then makes authenticated calls whose answers it verifies; sequence numbers rise from 1', async () => {
		const b = fakeBridge();
		const c = mk(b);
		const info = await c.pair(V.code);
		expect(info).toMatchObject({ address: 'qor1abc', network: 'diana', bridgeId: 'bridge-9' });
		expect(await c.call('/v2/identity')).toEqual({ address: 'qor1abc' });
		expect(await c.call('/v2/identity')).toEqual({ address: 'qor1abc' });
		const seqs = b.seen.filter((s) => s.headers['x-liro-seq']).map((s) => s.headers['x-liro-seq']);
		expect(seqs).toEqual(['1', '2']);
		for (const s of b.seen) expect(s.headers['x-liro-bridge']).toBe('2');
		await c.close();
		expect(c.session).toBeNull();
		await expect(c.call('/v2/identity')).rejects.toBeInstanceOf(BridgeError);
	});

	it('a malformed code sends nothing at all', async () => {
		const b = fakeBridge();
		await expect(mk(b).pair('one two three')).rejects.toBeInstanceOf(BadCode);
		expect(b.seen).toEqual([]);
	});

	it('the wrong code never learns a thing: the bridge refuses the proof and the page ends unpaired', async () => {
		const b = fakeBridge();
		const c = mk(b);
		await expect(
			c.pair('abandon ability able about above absent absorb absurd')
		).rejects.toMatchObject({ code: 'BAD_PROOF' });
		expect(c.session).toBeNull();
	});

	it('an answer with a wrong or missing MAC is refused, whatever it says', async () => {
		for (const o of [{ badRmac: true }, { noRmac: true }]) {
			const b = fakeBridge(o);
			const c = mk(b);
			await c.pair(V.code);
			await expect(c.call('/v2/identity'), JSON.stringify(o)).rejects.toBeInstanceOf(NotYourBridge);
		}
	});

	it('a bridge on another origin binding is not paired with (the proofs cannot match)', async () => {
		const b = fakeBridge({ origin: 'https://other.example' });
		await expect(
			new BridgeClient({
				base: 'http://127.0.0.1:7777',
				origin: 'https://app.example',
				fetch: b.f
			}).pair(V.code)
		).rejects.toBeTruthy();
	});

	it('only http://127.0.0.1:<port> is a bridge address', () => {
		for (const base of [
			'http://localhost:7777',
			'https://127.0.0.1:7777',
			'http://127.0.0.1',
			'http://127.0.0.1:7777/x',
			'http://192.168.1.2:7777',
			'http://evil.example:7777'
		])
			expect(
				() =>
					new BridgeClient({
						base,
						origin: 'https://a',
						fetch: (async () => new Response()) as never
					}),
				base
			).toThrow();
	});

	it('a failed fetch (the signer is not running, or the browser permission was refused) is said in plain words', async () => {
		const c = new BridgeClient({
			base: 'http://127.0.0.1:7777',
			origin: 'https://app.example',
			fetch: (async () => {
				throw new TypeError('Failed to fetch');
			}) as never
		});
		for (const f of [() => c.status(), () => c.pair(V.code)])
			await expect(f()).rejects.toMatchObject({
				code: 'UNREACHABLE',
				message: bridgeUnreachable,
				status: 0
			});
	});

	it('pageBegin makes a fresh 32-byte nonce each time', () => {
		const a = pageBegin();
		const b = pageBegin();
		expect(a.np.length).toBe(32);
		expect(hex(a.np)).not.toBe(hex(b.np));
	});
});
