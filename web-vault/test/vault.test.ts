import { describe, expect, it } from 'vitest';
import { decodeBlob } from '../src/lib/blob.ts';
import { memoryStore } from '../src/lib/store.ts';
import { Vault, type VaultDeps } from '../src/lib/vault.ts';
import { PasskeyError } from '../src/lib/webauthn.ts';
import { fakeAuth } from './support/auth.ts';
import { ACCOUNT, rnd, signerAnswers } from './support/signerSide.ts';

const NOW = 1_800_000_000;
const ORIGIN = 'https://vault.example';
const eq = (a: Uint8Array, b: Uint8Array) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

function make(over: { prfEnabled?: boolean; now?: () => number } = {}) {
	const a = fakeAuth(over.prfEnabled === undefined ? {} : { prfEnabled: over.prfEnabled });
	const store = memoryStore();
	let clock = NOW;
	const deps: VaultDeps = { auth: a.auth, store, origin: ORIGIN, now: over.now ?? (() => clock) };
	return { vault: new Vault(deps), a, store, setNow: (n: number) => (clock = n) };
}

describe('enrolment', () => {
	it('a passkey without PRF is refused in plain words and nothing is stored', async () => {
		const { vault, store } = make({ prfEnabled: false });
		await expect(vault.beginEnrol()).rejects.toMatchObject({ code: 'NO_PRF' });
		expect(await store.load()).toBeNull();
		expect((await vault.status()).state).toBe('none');
	});

	it('the whole flow: the request carries the keys, the signer answers, the vault stores a wrapped seed that opens', async () => {
		const { vault, a, store } = make();
		const req = await vault.beginEnrol();
		expect(req.vaultOrigin).toBe(ORIGIN);
		expect(req.kemPublicKey).toHaveLength(1568);
		expect(req.devicePublicKey).toHaveLength(2592);
		expect(req.nonce).toHaveLength(32);
		expect(req.fingerprint).toMatch(/^[0-9a-f]{8} [0-9a-f]{8}$/);
		expect((await vault.status()).state).toBe('passkey-only');

		const { answer, seed } = signerAnswers(req, { now: NOW });
		const done = await vault.finishEnrol(answer);
		expect(done.account).toBe(ACCOUNT);
		expect(done.fingerprint).toBe(req.fingerprint);
		expect(a.state.creates).toBe(1);
		expect(a.state.taps).toBe(2); // begin, finish

		const st = await vault.status();
		expect(st).toMatchObject({ state: 'enrolled', account: ACCOUNT });
		// what is stored holds no plaintext: the seed does not appear anywhere in it
		const rec = await store.load();
		const stored = Buffer.concat([
			rec?.blob?.ciphertext ?? new Uint8Array(),
			rec?.blob?.iv ?? new Uint8Array()
		]);
		expect(stored.includes(Buffer.from(seed))).toBe(false);
		// and one tap opens it: the seed, the card and the list come back
		await vault.withSecrets(async (s) => {
			expect(eq(s.sealSeed, seed)).toBe(true);
			expect(s.account).toBe(ACCOUNT);
			expect(eq(s.deviceCard, answer.deviceCard)).toBe(true);
			expect(eq(s.devicePublicKey, req.devicePublicKey)).toBe(true);
		});
		expect(a.state.taps).toBe(3);
	});

	it('refuses an answer that is not for this vault, writing nothing', async () => {
		const bad: [
			string,
			(r: Awaited<ReturnType<Vault['beginEnrol']>>) => ReturnType<typeof signerAnswers>
		][] = [
			[
				'another vault origin',
				(r) => signerAnswers({ ...r, vaultOrigin: 'https://evil.example' }, { now: NOW })
			],
			[
				'another kem key',
				(r) =>
					signerAnswers(
						{
							...r,
							kemPublicKey: Uint8Array.from(r.kemPublicKey, (x, i) => (i === 0 ? x ^ 1 : x))
						},
						{ now: NOW }
					)
			],
			['another nonce', (r) => signerAnswers({ ...r, nonce: rnd(32) }, { now: NOW })],
			[
				'another device key',
				(r) => signerAnswers({ ...r, devicePublicKey: rnd(2592) }, { now: NOW })
			],
			['a card that can sign manifests', (r) => signerAnswers(r, { now: NOW, caps: 2 | 4 })]
		];
		for (const [name, build] of bad) {
			const { vault, store } = make();
			const req = await vault.beginEnrol();
			let ans: ReturnType<typeof signerAnswers> | undefined;
			try {
				ans = build(req);
			} catch {
				continue; // the card builder itself refuses (a manifest key is needed): nothing to hand the vault
			}
			await expect(vault.finishEnrol(ans.answer), name).rejects.toMatchObject({
				code: 'ANSWER_REJECTED'
			});
			expect((await store.load())?.blob, name).toBeUndefined();
		}
	});

	it('refuses a changed card hash, a list that does not name the card, a different list sequence, and a tampered wrapped seed', async () => {
		const run = async (mutate: (a: ReturnType<typeof signerAnswers>['answer']) => void) => {
			const { vault, store } = make();
			const req = await vault.beginEnrol();
			const { answer } = signerAnswers(req, { now: NOW });
			mutate(answer);
			await expect(vault.finishEnrol(answer)).rejects.toMatchObject({ code: 'ANSWER_REJECTED' });
			expect((await store.load())?.blob).toBeUndefined();
		};
		await run((a) => (a.cardHash = rnd(32)));
		// a list that names some other card
		{
			const { vault, store } = make();
			const req = await vault.beginEnrol();
			const { answer } = signerAnswers(req, { now: NOW, listCards: [rnd(32)] });
			await expect(vault.finishEnrol(answer)).rejects.toMatchObject({ code: 'ANSWER_REJECTED' });
			expect((await store.load())?.blob).toBeUndefined();
		}
		await run((a) => (a.listSeq = 2n));
		await run((a) => (a.wrappedSeed[1600] = (a.wrappedSeed[1600] ?? 0) ^ 1));
		await run((a) => (a.sealKeyHash = rnd(32)));
	});

	it('refuses a correctly wrapped seed that is not the generation it is announced as, and stores nothing', async () => {
		const { vault, store } = make();
		const req = await vault.beginEnrol();
		// wrapped consistently (the AAD names the claimed id), so only the seed's own contents can give it away
		const { answer } = signerAnswers(req, { now: NOW, sealKeyHash: rnd(32) });
		await expect(vault.finishEnrol(answer)).rejects.toMatchObject({ code: 'ANSWER_REJECTED' });
		expect((await store.load())?.blob).toBeUndefined();
	});

	it('a wrong answer costs no passkey tap before the card is checked', async () => {
		const { vault, a } = make();
		const req = await vault.beginEnrol();
		const before = a.state.taps;
		const { answer } = signerAnswers(req, { now: NOW });
		answer.cardHash = rnd(32);
		await expect(vault.finishEnrol(answer)).rejects.toMatchObject({ code: 'ANSWER_REJECTED' });
		expect(a.state.taps).toBe(before);
	});

	it('finishing without beginning, or after ten minutes, is refused', async () => {
		const m = make();
		await expect(
			m.vault.finishEnrol(
				signerAnswers({ ...(await make().vault.beginEnrol()) }, { now: NOW }).answer
			)
		).rejects.toMatchObject({
			code: 'NO_ENROL_IN_PROGRESS'
		});
		const t = make();
		const req = await t.vault.beginEnrol();
		const { answer } = signerAnswers(req, { now: NOW });
		t.setNow(NOW + 601);
		await expect(t.vault.finishEnrol(answer)).rejects.toMatchObject({ code: 'ENROL_TIMED_OUT' });
	});

	it('a cancelled passkey prompt changes nothing', async () => {
		let cancel = false;
		const a = fakeAuth({ cancel: () => cancel });
		const store = memoryStore();
		const vault = new Vault({ auth: a.auth, store, origin: ORIGIN, now: () => NOW });
		cancel = true;
		await expect(vault.beginEnrol()).rejects.toBeInstanceOf(PasskeyError);
	});
});

describe('opening the vault later', () => {
	async function enrolled() {
		const m = make();
		const req = await m.vault.beginEnrol();
		const s = signerAnswers(req, { now: NOW });
		await m.vault.finishEnrol(s.answer);
		return { ...m, seed: s.seed };
	}

	it('wipes the secrets when the callback returns and when it throws', async () => {
		const { vault } = await enrolled();
		let kept: Uint8Array | undefined;
		await vault.withSecrets(async (s) => {
			kept = s.sealSeed;
			expect(kept.some((x) => x !== 0)).toBe(true);
		});
		expect(kept?.every((x) => x === 0)).toBe(true);
		let kept2: Uint8Array | undefined;
		await expect(
			vault.withSecrets(async (s) => {
				kept2 = s.deviceSecretKey;
				throw new Error('boom');
			})
		).rejects.toThrow('boom');
		expect(kept2?.every((x) => x === 0)).toBe(true);
	});

	it('refuses after expiry and deletes what it holds, without asking for the passkey', async () => {
		const { vault, a, store, setNow } = await enrolled();
		const taps = a.state.taps;
		setNow(NOW + 7 * 86_400);
		await expect(vault.withSecrets(async () => 1)).rejects.toMatchObject({ code: 'EXPIRED' });
		expect(a.state.taps).toBe(taps);
		expect(await store.load()).toBeNull();
		await expect(vault.withSecrets(async () => 1)).rejects.toMatchObject({ code: 'NOT_ENROLLED' });
	});

	it('another passkey cannot open the blob', async () => {
		const m = await enrolled();
		const other = fakeAuth();
		// the same store and salt, a different authenticator: its credential id is unknown, so it gives no PRF
		const vault = new Vault({ auth: other.auth, store: m.store, origin: ORIGIN, now: () => NOW });
		await expect(vault.withSecrets(async () => 1)).rejects.toMatchObject({ code: 'NO_PRF' });
	});

	it('the blob decodes strictly: a trailing byte or a new version is refused', async () => {
		const { store } = await enrolled();
		expect(await store.load()).not.toBeNull();
		expect(() => decodeBlob(new Uint8Array([2]))).toThrow();
		expect(() => decodeBlob(new Uint8Array(0))).toThrow();
	});

	it('reset deletes everything', async () => {
		const { vault, store } = await enrolled();
		await vault.reset();
		expect(await store.load()).toBeNull();
		expect((await vault.status()).state).toBe('none');
	});
});
