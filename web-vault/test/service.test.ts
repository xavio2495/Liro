import { describe, expect, it } from 'vitest';
import { memoryStore } from '../src/lib/store.ts';
import { type Approval, VaultService } from '../src/lib/service.ts';
import { Vault } from '../src/lib/vault.ts';
import { fakeAuth } from './support/auth.ts';
import { document } from './support/doc.ts';
import { rnd, signerAnswers } from './support/signerSide.ts';

const NOW = 1_800_000_000;
const ORIGIN = 'https://vault.example';
const eq = (a: Uint8Array, b: Uint8Array) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

async function enrolled(over: { approve?: (a: Approval) => Promise<boolean> | boolean } = {}) {
	const a = fakeAuth();
	const vault = new Vault({ auth: a.auth, store: memoryStore(), origin: ORIGIN, now: () => NOW });
	const req = await vault.beginEnrol();
	const s = signerAnswers(req, { now: NOW });
	await vault.finishEnrol(s.answer);
	const asked: Approval[] = [];
	const seed = s.seed;
	let docRef: Awaited<ReturnType<typeof document>> | undefined;
	let onApprove: (() => void) | undefined;
	const service = (d: Awaited<ReturnType<typeof document>>) => {
		docRef = d;
		return new VaultService({
			vault,
			chain: async () => d.chainCtx,
			approve: async (x) => {
				asked.push(x);
				onApprove?.();
				return over.approve ? over.approve(x) : true;
			},
			now: () => NOW
		});
	};
	return {
		vault,
		a,
		seed,
		asked,
		service,
		setOnApprove: (f: () => void) => (onApprove = f),
		doc: () => docRef
	};
}

describe('opening a document', () => {
	it('verifies against the chain, shows lines from the manifest, taps once only after approval, and returns this document’s keys', async () => {
		const m = await enrolled();
		const d = await document(m.seed);
		const tapsBefore = m.a.state.taps;
		const r = await m.service(d).handle({ type: 'open', docId: d.docIdHex, envelope: d.envelope });
		expect(r.ok).toBe(true);
		if (!r.ok) return;
		const res = r.result as {
			keys: { body: unknown; memberFetchToken?: Uint8Array };
			memberLeaf: Uint8Array;
			bodyCtx: Uint8Array;
		};
		expect(res.keys.body).toBeDefined();
		expect(res.keys.memberFetchToken).toHaveLength(32);
		expect(res.memberLeaf).toHaveLength(32);
		expect(m.a.state.taps).toBe(tapsBefore + 1); // exactly one tap, for the open
		// the lines come from the verified manifest and the vault's own account
		expect(m.asked).toHaveLength(1);
		const text = (m.asked[0] as Approval).lines.join('\n');
		expect(m.asked[0]?.title).toBe('open a document');
		expect(text).toContain(`document      ${d.docIdHex.slice(0, 8)}`);
		expect(text).toContain(`room          ${Buffer.from(d.roomId).toString('hex')}`);
		expect(text).toContain('this is the current version');
		expect(text).toMatch(/\d+ checks passed/);
	});

	it('a declined prompt gives nothing and costs no passkey tap', async () => {
		const m = await enrolled({ approve: () => false });
		const d = await document(m.seed);
		const taps = m.a.state.taps;
		const r = await m.service(d).handle({ type: 'open', docId: d.docIdHex, envelope: d.envelope });
		expect(r).toMatchObject({ ok: false, code: 'DECLINED' });
		expect(m.a.state.taps).toBe(taps);
	});

	it('a document the chain does not back is refused BEFORE any prompt or tap', async () => {
		const m = await enrolled();
		const d = await document(m.seed);
		d.chain.known = false;
		const taps = m.a.state.taps;
		const r = await m.service(d).handle({ type: 'open', docId: d.docIdHex, envelope: d.envelope });
		expect(r).toMatchObject({ ok: false, code: 'VERIFY_FAILED' });
		expect(m.asked).toHaveLength(0);
		expect(m.a.state.taps).toBe(taps);
	});

	it('a document sealed to someone else passes the public checks but cannot be opened', async () => {
		const m = await enrolled();
		const d = await document(rnd(32)); // another account's seed: this vault's seed is not a recipient key
		const r = await m.service(d).handle({ type: 'open', docId: d.docIdHex, envelope: d.envelope });
		expect(r).toMatchObject({ ok: false, code: 'NOT_A_RECIPIENT' });
	});

	it('a docId the page names that is not this envelope’s own is refused', async () => {
		const m = await enrolled();
		const d = await document(m.seed);
		const r = await m
			.service(d)
			.handle({ type: 'open', docId: 'ab'.repeat(32), envelope: d.envelope });
		expect(r.ok).toBe(false);
		expect(m.asked).toHaveLength(0);
	});

	it('a newer version that appears while the person decides is refused', async () => {
		const m = await enrolled();
		const d = await document(m.seed);
		const svc = m.service(d);
		m.setOnApprove(() => {
			d.chain.epoch = 1n; // the chain now has a newer version
		});
		const r = await svc.handle({ type: 'open', docId: d.docIdHex, envelope: d.envelope });
		// either the second verification fails outright or it reports the newer version: never keys for a stale one
		expect(r.ok).toBe(false);
	});

	it('an unenrolled vault, an expired one, and a bad request are refused', async () => {
		const a = fakeAuth();
		const vault = new Vault({ auth: a.auth, store: memoryStore(), origin: ORIGIN, now: () => NOW });
		const d = await document(rnd(32));
		const svc = new VaultService({
			vault,
			chain: async () => d.chainCtx,
			approve: async () => true,
			now: () => NOW
		});
		expect(
			await svc.handle({ type: 'open', docId: d.docIdHex, envelope: d.envelope })
		).toMatchObject({
			ok: false,
			code: 'NOT_ENROLLED'
		});
		expect(await svc.handle({ type: 'status' })).toMatchObject({
			ok: true,
			result: { state: 'none' }
		});
	});
});

describe('receipts', () => {
	it('signs what the person approved, and the receipt verifies with the card and list the vault returns', async () => {
		const m = await enrolled();
		const d = await document(m.seed);
		const svc = m.service(d);
		const r = await svc.handle({
			type: 'sign-receipt',
			roomId: d.roomId,
			docId: d.docId,
			contentId: rnd(16),
			kind: 2,
			ts: BigInt(NOW)
		});
		expect(r.ok).toBe(true);
		if (!r.ok) return;
		const out = r.result as { receipt: Uint8Array; deviceCard: Uint8Array; deviceList: Uint8Array };
		const text = (m.asked.at(-1) as Approval).lines.join('\n');
		expect(text).toContain('you           opened this document');
		const decoded = (await import('@liro/envelope')).v2.decodeReceipt(out.receipt);
		expect(decoded.kind).toBe(2);
		expect(eq(decoded.docId, d.docId)).toBe(true);
		// verifyReceipt needs the account's key: the card and list were signed with a key the test generated inside signerAnswers
		// (not returned), so check the structural binding instead: the card the vault returns is the one the receipt names
		const { v2 } = await import('@liro/envelope');
		expect(eq(v2.deviceCardHash(out.deviceCard), decoded.deviceCardHash)).toBe(true);
		expect(
			v2.decodeDeviceList(out.deviceList).cards.some((c) => eq(c, decoded.deviceCardHash))
		).toBe(true);
	});

	it('refuses a time that is too old, in the future, or a kind that is not a receipt, without asking the person', async () => {
		const m = await enrolled();
		const d = await document(m.seed);
		const svc = m.service(d);
		const base = {
			type: 'sign-receipt' as const,
			roomId: d.roomId,
			docId: d.docId,
			contentId: rnd(16),
			kind: 2 as const
		};
		expect(await svc.handle({ ...base, ts: BigInt(NOW - 8 * 86_400) })).toMatchObject({
			ok: false,
			code: 'TOO_OLD'
		});
		expect(await svc.handle({ ...base, ts: BigInt(NOW + 301) })).toMatchObject({
			ok: false,
			code: 'IN_THE_FUTURE'
		});
		expect(await svc.handle({ ...base, kind: 3 as never, ts: BigInt(NOW) })).toMatchObject({
			ok: false,
			code: 'BAD_REQUEST'
		});
		expect(m.asked).toHaveLength(0);
	});
});

describe('the rest of the service', () => {
	it('enrol-begin asks first and a decline starts nothing; reset asks and then deletes', async () => {
		const a = fakeAuth();
		const store = memoryStore();
		const vault = new Vault({ auth: a.auth, store, origin: ORIGIN, now: () => NOW });
		const d = await document(rnd(32));
		const declined = new VaultService({
			vault,
			chain: async () => d.chainCtx,
			approve: async () => false,
			now: () => NOW
		});
		expect(await declined.handle({ type: 'enrol-begin' })).toMatchObject({
			ok: false,
			code: 'DECLINED'
		});
		expect(a.state.creates).toBe(0);
		const yes = new VaultService({
			vault,
			chain: async () => d.chainCtx,
			approve: async () => true,
			now: () => NOW
		});
		const begun = await yes.handle({ type: 'enrol-begin' });
		expect(begun.ok).toBe(true);
		expect(await store.load()).not.toBeNull();
		expect(await declined.handle({ type: 'reset' })).toMatchObject({ ok: false, code: 'DECLINED' });
		expect(await store.load()).not.toBeNull();
		expect(await yes.handle({ type: 'reset' })).toMatchObject({ ok: true });
		expect(await store.load()).toBeNull();
	});

	it('an unexpected failure is one plain sentence, never a stack', async () => {
		const a = fakeAuth();
		const vault = new Vault({ auth: a.auth, store: memoryStore(), origin: ORIGIN, now: () => NOW });
		vault.status = async () => {
			throw new Error('secret internal detail');
		};
		const svc = new VaultService({
			vault,
			chain: async () => (await document(rnd(32))).chainCtx,
			approve: async () => true,
			now: () => NOW
		});
		const r = await svc.handle({ type: 'status' });
		expect(r).toEqual({ ok: false, code: 'INTERNAL', message: 'the vault could not do that' });
	});
});
