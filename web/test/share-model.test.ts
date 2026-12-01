import { describe, expect, it } from 'vitest';
import { GatewayError } from '../src/lib/gateway/client.ts';
import { mockGateway } from '../src/lib/gateway/mock.ts';
import { toB64url, verifierHash } from '../src/lib/gateway/tokens.ts';
import { ShareModel, type Person } from '../src/lib/share/model.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));

async function shared(opts: { hook?: (op: string) => void } = {}) {
	const t = { v: 1_800_000_000 };
	const gateway = mockGateway({
		config: { partSize: 1000 },
		now: () => t.v,
		...(opts.hook ? { hook: opts.hook } : {})
	});
	const link = rnd(32);
	const del = rnd(32);
	const init = await gateway.initUpload({
		blobs: [
			{
				role: 'body',
				size: 50,
				ttlDays: 7,
				fetchVerifiers: [{ kind: 'link', id: 'l', h: await verifierHash(link) }],
				deleteVerifier: await verifierHash(del)
			}
		]
	});
	const b = init.blobs[0]!;
	await gateway.putPart(b.partUrls[0]!, rnd(50));
	await gateway.completeUpload(init.uploadId, init.uploadCap, { blobs: [{ blobId: b.blobId }] });
	const seen: Person[][] = [];
	const model = new ShareModel({
		gateway,
		blobIds: [b.blobId],
		deleteToken: toB64url(del),
		ttlChoices: [1, 3, 7, 15, 30],
		onPeopleChanged: (p) => void seen.push(p)
	});
	return { model, gateway, t, link: toB64url(link), blobId: b.blobId, seen };
}

describe('people', () => {
	it('adds, ignores duplicates and blanks, sets per-person expiry and removes', async () => {
		const { model, seen } = await shared();
		await model.addPerson(' qor1alice ', 'Alice');
		await model.addPerson('qor1alice');
		await model.addPerson('   ');
		expect(model.state.people).toEqual([{ id: 'qor1alice', name: 'Alice', expiresInDays: null }]);
		await model.setPersonExpiry('qor1alice', 30);
		expect(model.state.people[0]?.expiresInDays).toBe(30);
		await model.removePerson('qor1alice');
		expect(model.state.people).toEqual([]);
		expect(seen.length).toBe(3); // add, expiry, remove each told the engine
	});
});

describe('the link', () => {
	it('starts on, 7 days, no limit', async () => {
		const { model } = await shared();
		expect(model.state.link).toEqual({ on: true, ttlDays: 7, limit: null });
	});

	it('changing the time and the limit changes them on the service, not only on screen', async () => {
		const { model, gateway, blobId, t, link } = await shared();
		await model.setLinkTtl(30);
		await model.setLinkLimit(1);
		expect(model.state.link).toMatchObject({ ttlDays: 30, limit: 1 });
		const b = gateway.state.blobs.get(blobId)!;
		expect(b.ttlDays).toBe(30);
		expect(b.downloadLimit).toBe(1);
		expect(b.expiresAt).toBe(t.v + 30 * 86_400);
		// the limit is enforced for the next visitor
		await gateway.mintToken(blobId, { kind: 'link', token: link });
		await expect(gateway.mintToken(blobId, { kind: 'link', token: link })).rejects.toMatchObject({
			code: 'DOWNLOAD_LIMIT_REACHED'
		});
	});

	it('ignores a time the service does not offer', async () => {
		const { model } = await shared();
		await model.setLinkTtl(5);
		expect(model.state.link.ttlDays).toBe(7);
	});

	it('stop sharing withdraws the blob: the next download is refused (GONE) and the link shows as off', async () => {
		const { model, gateway, blobId, link } = await shared();
		await model.stopLink();
		expect(model.state.link.on).toBe(false);
		await expect(gateway.mintToken(blobId, { kind: 'link', token: link })).rejects.toMatchObject({
			code: 'GONE'
		});
	});

	it('a service failure leaves the screen as it was and says so in a sentence', async () => {
		let fail = false;
		const { model } = await shared({
			hook: (op) => {
				if (fail && op === 'patchBlob') throw new GatewayError('UNAVAILABLE', 'down', 503);
			}
		});
		fail = true;
		await model.setLinkTtl(30);
		expect(model.state.link.ttlDays).toBe(7);
		expect(model.state.error).toMatch(/couldn't save/);
		expect(model.state.busy).toBe(false);
	});

	it('changing a file that has already expired is a clear message, not a silent failure', async () => {
		const { model, t } = await shared();
		t.v += 10 * 86_400;
		await model.setLinkTtl(30);
		expect(model.state.error).toMatch(/already expired/);
		expect(model.state.link.ttlDays).toBe(7);
	});
});
