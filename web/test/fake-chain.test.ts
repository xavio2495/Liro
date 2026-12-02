import { v2 } from '@liro/envelope';
import { describe, expect, it } from 'vitest';
import { FakeChain, FLAG, ROLE, Revert } from '../src/lib/chain/fake.ts';
import { readerFromViews } from '../src/lib/chain/views.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const T0 = 1_800_000_000n;
const revert = (f: () => unknown) => {
	try {
		f();
		return 'no revert';
	} catch (e) {
		return e instanceof Revert ? e.error : String(e);
	}
};

function setup(flags = 0) {
	const chain = new FakeChain({ start: T0, blockSeconds: 2n });
	const admin = rnd(20);
	const up = rnd(20);
	const relayer = rnd(20);
	const roomId = chain.createRoom(admin, rnd(32), {
		admin,
		flags,
		uploaders: flags & FLAG.anonDrop ? [] : [up],
		relayers: [relayer],
		guardians: [admin]
	});
	const op = (
		manifestHash: Uint8Array,
		epoch = 0n,
		prev = new Uint8Array(32),
		docId?: Uint8Array
	) => ({
		roomId,
		docId: docId ?? v2.docIdEpoch0(roomId, manifestHash),
		epoch,
		manifestHash,
		prevManifestHash: prev,
		formatVersion: 2
	});
	return { chain, admin, up, relayer, roomId, op };
}

describe('FakeChain: the anchor rules of the contract spec', () => {
	it('an uploader or a relayer anchors; nobody else; paused and unknown rooms revert', () => {
		const { chain, up, relayer, roomId, op } = setup();
		const m = rnd(32);
		expect(revert(() => chain.anchor(rnd(20), op(m)))).toBe('NotAuthorized');
		chain.anchor(up, op(m));
		chain.anchor(relayer, op(rnd(32)));
		expect(revert(() => chain.pause(up, roomId))).toBe('NotAuthorized'); // an uploader may not pause
	});

	it('pause needs the admin or a guardian, and blocks anchoring', () => {
		const { chain, admin, up, roomId, op } = setup();
		expect(revert(() => chain.pause(up, roomId))).toBe('NotAuthorized');
		chain.pause(admin, roomId);
		expect(revert(() => chain.anchor(up, op(rnd(32))))).toBe('RoomPaused');
		chain.unpause(admin, roomId);
		chain.anchor(up, op(rnd(32)));
		expect(revert(() => chain.anchor(up, { ...op(rnd(32)), roomId: rnd(32) }))).toBe('UnknownRoom');
	});

	it('the epoch-0 docId is derived from the manifest hash; empty fields and a wrong format version revert', () => {
		const { chain, up, op } = setup();
		const m = rnd(32);
		expect(revert(() => chain.anchor(up, op(m, 0n, new Uint8Array(32), rnd(32))))).toBe('BadDocId');
		expect(revert(() => chain.anchor(up, op(new Uint8Array(32))))).toBe('EmptyField');
		expect(revert(() => chain.anchor(up, { ...op(m), formatVersion: 1 }))).toBe('BadFormatVersion');
		expect(revert(() => chain.anchor(up, op(m, 0n, rnd(32))))).toBe('PrevMismatch');
	});

	it('epochs advance by one, with the previous hash, and never repeat a hash', async () => {
		const { chain, up, roomId, op } = setup();
		const m0 = rnd(32);
		const first = op(m0);
		chain.anchor(up, first);
		expect(revert(() => chain.anchor(up, op(rnd(32), 0n)))).toBe('no revert'); // another document
		expect(revert(() => chain.anchor(up, first))).toBe('WrongEpoch'); // epoch 0 again
		const m1 = rnd(32);
		expect(
			revert(() => chain.anchor(up, { ...op(m1, 1n, m0), docId: first.docId, epoch: 2n }))
		).toBe('WrongEpoch');
		expect(revert(() => chain.anchor(up, { ...op(m1, 1n, rnd(32)), docId: first.docId }))).toBe(
			'PrevMismatch'
		);
		chain.anchor(up, { ...op(m1, 1n, m0), docId: first.docId });
		expect(revert(() => chain.anchor(up, { ...op(m0, 1n, m1), docId: first.docId }))).toBe(
			'StaleEpoch'
		);
		const d = await chain.getDocument(roomId, first.docId);
		expect(d.epoch).toBe(1n);
		expect(Array.from(d.manifestHash)).toEqual(Array.from(m1));
		// history keeps epoch 0 with the time it was superseded
		const a0 = await chain.anchorAt(roomId, first.docId, 0n);
		expect(Array.from(a0.manifestHash)).toEqual(Array.from(m0));
		expect(a0.status).toBe(1);
		expect(a0.anchoredAt).toBeLessThanOrEqual(d.anchoredAt);
		expect((await chain.anchorAt(roomId, first.docId, 2n)).status).toBe(0);
	});

	it('an unknown document has status 0 and does not revert; a retired one cannot be anchored again', async () => {
		const { chain, admin, up, roomId, op } = setup();
		expect((await chain.getDocument(roomId, rnd(32))).status).toBe(0);
		const m = rnd(32);
		const o = op(m);
		chain.anchor(up, o);
		chain.retireDocument(admin, roomId, o.docId);
		expect(revert(() => chain.anchor(up, { ...op(rnd(32), 1n, m), docId: o.docId }))).toBe(
			'Retired'
		);
	});

	it('an anonymous-drop room refuses uploaders; only relayers anchor there', () => {
		const { chain, admin, relayer, roomId, op } = setup(FLAG.anonDrop);
		expect(revert(() => chain.grantRole(admin, roomId, rnd(20), ROLE.uploader))).toBe('BadFlags');
		chain.anchor(relayer, op(rnd(32)));
		expect(
			revert(() =>
				chain.createRoom(admin, rnd(32), { admin, flags: FLAG.anonDrop, uploaders: [rnd(20)] })
			)
		).toBe('BadFlags');
	});
});

describe('FakeChain: role intervals and the reader derived from the views', () => {
	it('records the uploader interval, a re-grant, a removal and a compromise', async () => {
		const { chain, admin, up, roomId } = setup();
		const r = readerFromViews(chain);
		const first = await r.uploaderInterval?.(roomId, up);
		expect(first).toMatchObject({ revokedAt: 0n, compromisedSince: 0n, regranted: false });
		expect(first?.grantedAt).toBeGreaterThan(0n);
		chain.advance(100n);
		chain.removeRole(admin, roomId, up, ROLE.uploader);
		expect((await r.uploaderInterval?.(roomId, up))?.revokedAt).toBeGreaterThan(0n);
		chain.advance(100n);
		chain.grantRole(admin, roomId, up, ROLE.uploader);
		const again = await r.uploaderInterval?.(roomId, up);
		expect(again).toMatchObject({ regranted: true, revokedAt: 0n });
		const since = chain.time - 50n;
		chain.markCompromised(admin, roomId, up, since);
		expect((await r.uploaderInterval?.(roomId, up))?.compromisedSince).toBe(since);
	});

	it('a relayer-only or role-less account has no uploader interval (rule 0); granting GRANTOR leaves the interval alone', async () => {
		const { chain, admin, up, relayer, roomId } = setup();
		const r = readerFromViews(chain);
		expect(await r.uploaderInterval?.(roomId, relayer)).toBeNull();
		expect(await r.uploaderInterval?.(roomId, rnd(20))).toBeNull();
		const before = await r.uploaderInterval?.(roomId, up);
		chain.grantRole(admin, roomId, up, ROLE.grantor);
		expect(await r.uploaderInterval?.(roomId, up)).toEqual(before);
	});

	it('markCompromised is bounded (30 days for a guardian) and only ever lowers the time', async () => {
		const { chain, admin, up, roomId } = setup();
		expect(revert(() => chain.markCompromised(admin, roomId, up, chain.time - 91n * 86_400n))).toBe(
			'NotAuthorized'
		);
		chain.markCompromised(admin, roomId, up, chain.time - 10n);
		const since = (await chain.roleIntervalOf(roomId, up)).compromisedSince;
		chain.markCompromised(admin, roomId, up, chain.time - 5n); // later: ignored
		expect((await chain.roleIntervalOf(roomId, up)).compromisedSince).toBe(since);
	});

	it('the reader maps room, document and anchor reads, and the log head moves with every state change', async () => {
		const { chain, up, roomId, op } = setup();
		const r = readerFromViews(chain);
		expect(await r.room(roomId)).toEqual({ flags: 0 });
		expect(await r.room(rnd(32))).toBeNull();
		const m = rnd(32);
		const o = op(m);
		const head0 = await chain.logHeadOf(roomId);
		expect(await r.getDocument(roomId, o.docId)).toBeNull();
		chain.anchor(up, o);
		expect((await r.getDocument(roomId, o.docId))?.epoch).toBe(0n);
		const head1 = await chain.logHeadOf(roomId);
		expect(head1.count).toBe(head0.count + 1n);
		expect(Array.from(head1.head)).not.toEqual(Array.from(head0.head));
	});

	it('account views: the card watermark only rises; a KEM key records the height it was registered at; a rotation is confirmed only at its height', async () => {
		const { chain } = setup();
		const a = rnd(20);
		chain.raiseCardsNotBefore(a, 500n);
		chain.raiseCardsNotBefore(a, 100n);
		expect(await chain.cardsNotBefore(a)).toBe(500n);
		const pk = rnd(1568);
		chain.setKemKey(a, pk);
		expect((await chain.kemKeyOf(a))?.registeredHeight).toBe(chain.height);
		const tx = rnd(32);
		chain.recordRotation(tx, 777n);
		expect(await chain.rotationConfirmed({ rotationTxHash: tx, rotationHeight: 777n })).toBe(
			'confirmed'
		);
		expect(await chain.rotationConfirmed({ rotationTxHash: tx, rotationHeight: 778n })).toBe(
			'not-confirmed'
		);
	});
});
