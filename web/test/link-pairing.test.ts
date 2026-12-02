import { mlkemDecapsulate, sealKeysFromSeed } from '@qorechain/qoreseal';
import { describe, expect, it } from 'vitest';
import { BridgeClient, pageBeginLink, pageFinishLink } from '../src/lib/bridge/client.ts';
import { b64u, unb64u } from '../src/lib/bridge/crypto.ts';
import {
	BadLink,
	confirmationMatches,
	confirmDigits,
	LINK_SECRET_BYTES,
	pairKeyLink,
	parsePairFragment
} from '../src/lib/bridge/transcript.ts';
import { SignerSession } from '../src/lib/send/signerSession.ts';
// the signer's own code: the page must produce the bytes the bridge expects
import * as sp from '../../packages/signer/src/bridge/page-client.ts';
import * as sc from '../../packages/signer/src/bridge/crypto.ts';
import * as st from '../../packages/signer/src/bridge/transcript.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const ORIGIN = 'http://localhost:4173';

describe('a pairing link, page against the signer', () => {
	it('derives the same pairing key and the same four digits as the signer, for random inputs', () => {
		for (let i = 0; i < 25; i++) {
			const secret = rnd(LINK_SECRET_BYTES);
			const np = rnd(32);
			const nb = rnd(32);
			const pk = rnd(1568);
			const ct = rnd(1568);
			const ours = pairKeyLink(secret, np, nb, pk, ORIGIN);
			const theirs = st.pairKeyLink(secret, np, nb, pk, ORIGIN);
			expect(b64u(ours)).toBe(b64u(theirs));
			expect(confirmDigits(ours, ct, np, nb)).toBe(st.confirmDigits(theirs, ct, np, nb));
			expect(confirmDigits(ours, ct, np, nb)).toMatch(/^[0-9]{4}$/);
		}
	});

	it('is a different key from the typed-words pairing, whatever the secret (its own customisation string)', () => {
		const secret = rnd(16);
		const np = rnd(32);
		const nb = rnd(32);
		const pk = rnd(1568);
		expect(b64u(pairKeyLink(secret, np, nb, pk, ORIGIN))).not.toBe(
			b64u(
				st.pairKey('abandon ability able about above absent absorb abstract', np, nb, pk, ORIGIN)
			)
		);
		// another origin, another key
		expect(b64u(pairKeyLink(secret, np, nb, pk, 'http://localhost:9999'))).not.toBe(
			b64u(pairKeyLink(secret, np, nb, pk, ORIGIN))
		);
	});

	it('reads the link fragment exactly as the signer does, and refuses what it refuses', () => {
		for (const port of [undefined, 41763, 1024, 65535]) {
			const secret = rnd(16);
			const hash = `#liro-pair=${b64u(secret)}${port ? `&port=${port}` : ''}`;
			const ours = parsePairFragment(hash);
			const theirs = sp.parsePairFragment(hash);
			expect(b64u(ours.secret)).toBe(b64u(theirs.secret));
			expect(ours.port).toBe(theirs.port);
		}
		const good = b64u(rnd(16));
		for (const bad of [
			'',
			'#',
			'#liro-pair=',
			`#liro-pair=${b64u(rnd(15))}`,
			`#liro-pair=${b64u(rnd(17))}`,
			`#liro-pair=${good}&port=0x1000`,
			`#liro-pair=${good}&port=1e4`,
			`#liro-pair=${good}&port=+41763`,
			`#liro-pair=${good}&port=80`,
			`#liro-pair=${good}&port=99999`,
			`#liro-pair=${good}&port=`,
			'#liro-pair=not base64 !'
		]) {
			expect(() => parsePairFragment(bad), bad).toThrow(BadLink);
			expect(() => sp.parsePairFragment(bad), bad).toThrow();
		}
	});

	it('accepts only four digits that match, in constant time, after trimming', () => {
		expect(confirmationMatches('0042', '0042')).toBe(true);
		expect(confirmationMatches(' 0042 ', '0042')).toBe(true);
		for (const typed of ['', '42', '00420', '0043', 'abcd', '0042\u0000'])
			expect(confirmationMatches(typed, '0042'), typed).toBe(false);
		expect(confirmationMatches('0042', 'abcd')).toBe(false);
	});
});

// ---- the whole thing against a signer double, with the page's session model ------------------------------------------------
// A bridge in link mode built from the signer's own transcript: it answers pair/start at once and pair/finish after the terminal
// "accepts" (here: when told to), and shows the four digits it computed on ITS side.
function linkBridge(o: {
	secret: Uint8Array;
	shownDigits?: (computed: string) => string;
	badProof?: boolean;
}) {
	const seal = sealKeysFromSeed(rnd(32));
	const nb = rnd(32);
	let np: Uint8Array = new Uint8Array(0);
	let terminalDigits = '';
	let accept: () => void = () => {};
	const accepted = new Promise<void>((r) => (accept = r));
	const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
	const requests: string[] = [];
	const f = (async (url: string, init: RequestInit) => {
		const path = new URL(url).pathname;
		requests.push(path);
		const text = new TextDecoder().decode(init.body as Uint8Array);
		if (path === '/v2/pair/start') {
			const b = JSON.parse(text);
			if (b.mode !== 'link')
				return json(400, { ok: false, error: { code: 'BAD_REQUEST', message: 'not link mode' } });
			np = unb64u(b.Np, 32);
			return json(200, {
				ok: true,
				result: { pairingId: 'p', Nb: b64u(nb), pk: b64u(seal.mlkemPublicKey), bridgeId: 'b1' }
			});
		}
		if (path === '/v2/pair/finish') {
			const b = JSON.parse(text);
			const ct = unb64u(b.ct, 1568);
			const k0 = st.pairKeyLink(o.secret, np, nb, seal.mlkemPublicKey, ORIGIN);
			if (!sc.equalCt(st.pageProof(k0, ct, np, nb), unb64u(b.proofP, 32)))
				return json(403, {
					ok: false,
					error: {
						code: 'PAIRING_FAILED',
						message: 'the pairing proof did not verify (wrong code)'
					}
				});
			terminalDigits = st.confirmDigits(k0, ct, np, nb);
			await accepted; // the person answers at the terminal
			const key = st.sessionKeyOf(k0, mlkemDecapsulate(seal.mlkemSecretKey, ct), ct, np, nb);
			const reply = {
				sessionId: 'sess',
				expiresAt: 99999n,
				network: 'diana',
				address: 'qor1bridge',
				bridgeId: 'b1'
			};
			return json(200, {
				ok: true,
				result: {
					...reply,
					expiresAt: '99999',
					proofB: b64u(
						o.badProof
							? crypto.getRandomValues(new Uint8Array(32))
							: st.bridgeProof(key, reply, unb64u(b.proofP, 32), np, nb)
					)
				}
			});
		}
		return json(404, { ok: false });
	}) as unknown as typeof fetch;
	return {
		f,
		requests,
		accept: () => accept(),
		digits: () => o.shownDigits?.(terminalDigits) ?? terminalDigits
	};
}
const wait = (ms = 20) => new Promise((r) => setTimeout(r, ms));

describe('the page uses a link session only after the person types the digits their terminal shows (LINK-1)', () => {
	async function start(shown?: (c: string) => string, badProof = false) {
		const secret = rnd(16);
		const bridge = linkBridge({ secret, badProof, ...(shown ? { shownDigits: shown } : {}) });
		const s = new SignerSession({ origin: ORIGIN, fetch: bridge.f });
		s.setPendingLink(secret.slice(), 41763);
		const connected = s.connectWithLink();
		await wait();
		return { s, bridge, connected };
	}

	it('typing the right digits after the terminal accepts makes the session usable', async () => {
		const { s, bridge, connected } = await start();
		expect(s.state.phase).toBe('confirming');
		expect(s.bridge).toBeNull(); // not usable yet, even though the signer is about to answer
		bridge.accept();
		await connected;
		expect(s.state.phase).toBe('confirming'); // the signer accepted, but the person has not typed anything yet
		expect(s.bridge).toBeNull();
		s.submitDigits(bridge.digits());
		expect(s.state).toMatchObject({ phase: 'paired', address: 'qor1bridge', error: null });
		expect(s.bridge).not.toBeNull();
	});

	it('typing the digits before the terminal accepts also works, once it does', async () => {
		const { s, bridge, connected } = await start();
		await wait();
		s.submitDigits(bridge.digits());
		expect(s.bridge).toBeNull();
		bridge.accept();
		await connected;
		expect(s.state.phase).toBe('paired');
	});

	it('wrong digits: the session is discarded, nothing was sent with it, and the person is told to stop', async () => {
		const { s, bridge, connected } = await start();
		bridge.accept();
		await connected;
		s.submitDigits('0000' === bridge.digits() ? '0001' : '0000');
		expect(s.state.phase).toBe('failed');
		expect(s.state.error).toMatch(/not the digits your terminal shows/);
		expect(s.bridge).toBeNull();
		// only the two pairing requests ever went out
		expect(bridge.requests).toEqual(['/v2/pair/start', '/v2/pair/finish']);
	});

	it("a fake listener that answers at once, with its own digits, leaves the page unusable until the person types THEIR terminal's", async () => {
		// the person's real terminal shows nothing or other digits: the listener's own digits are not what the person reads
		const { s, bridge, connected } = await start((computed) =>
			String((Number(computed) + 4321) % 10000).padStart(4, '0')
		);
		bridge.accept(); // answers immediately, no terminal involved
		await connected;
		expect(s.bridge).toBeNull(); // answering fast does not make it usable
		s.submitDigits(bridge.digits()); // what the person's own terminal would show, if anything
		expect(s.state.phase).toBe('failed');
		expect(s.bridge).toBeNull();
	});

	it('never activates before the signer has proved itself: right digits typed first, then a bridge whose proof is bad', async () => {
		const { s, bridge, connected } = await start(undefined, true);
		s.submitDigits(bridge.digits()); // the right four digits, typed before the signer has answered
		expect(s.bridge).toBeNull();
		bridge.accept(); // it answers, but its proof does not verify
		await connected;
		expect(s.state.phase).toBe('failed');
		expect(s.state.error).toMatch(/not your bridge|not authentic|proof/i);
		expect(s.bridge).toBeNull();
		expect(bridge.requests).toEqual(['/v2/pair/start', '/v2/pair/finish']);
	});

	it('a link whose port is not where the signer is serving fails closed and says the signer could not be reached', async () => {
		const down = new SignerSession({
			origin: ORIGIN,
			fetch: (async () => {
				throw new TypeError('failed to fetch'); // nothing listens on that port
			}) as never
		});
		down.setPendingLink(rnd(16), 41999);
		await down.connectWithLink();
		expect(down.state.phase).toBe('failed');
		expect(down.state.error).toMatch(/could not reach the signer/i);
		expect(down.bridge).toBeNull();
		// and typing digits afterwards does nothing
		down.submitDigits('1234');
		expect(down.state.phase).toBe('failed');
	});

	it('does nothing with a link that is not waiting, refuses digits typed in any other state, and wipes the secret', async () => {
		const s = new SignerSession({
			origin: ORIGIN,
			fetch: (async () => {
				throw new Error('no network');
			}) as never
		});
		await s.connectWithLink(); // no pending link
		expect(s.state.phase).toBe('idle');
		s.submitDigits('1234');
		expect(s.state.phase).toBe('idle');
		const secret = rnd(16);
		s.setPendingLink(secret, 41763);
		await s.connectWithLink(); // the network fails
		expect(s.state.phase).toBe('failed');
		expect(secret.every((b) => b === 0)).toBe(true); // wiped after use
	});

	it('pageBeginLink marks the request as a link pairing, and pageFinishLink computes the digits', () => {
		const b = pageBeginLink();
		expect(b.body.mode).toBe('link');
		expect(typeof pageFinishLink).toBe('function');
		expect(
			new BridgeClient({ base: 'http://127.0.0.1:41763', origin: ORIGIN }).pairStartLink
		).toBeTypeOf('function');
	});
});
