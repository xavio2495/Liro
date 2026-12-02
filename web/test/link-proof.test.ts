import { v2 } from '@liro/envelope';
import { type GatewayClient, mockGateway } from '@liro/gateway-client';
import { describe, expect, it } from 'vitest';
import { DownloadFlow } from '../src/lib/download/model.ts';
import { send, world } from './support/world.ts';

// A gateway that checks the chain wants a proof with every link token request (SVC: ACCESS_POLICY=chain). The page must send
// the link's own leaf, which is one of the leaves the manifest publishes, with the link id, the epoch and the document.
describe('the proof the page sends with a link token request', () => {
	const recording = () => {
		const inner = mockGateway({ config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
		const asked: Array<{ blobId: string; req: Parameters<GatewayClient['mintToken']>[1] }> = [];
		const gateway: GatewayClient = {
			...inner,
			mintToken: (blobId, req) => {
				asked.push({ blobId, req });
				return inner.mintToken(blobId, req);
			}
		};
		return { gateway, asked };
	};

	it('carries the link leaf from the manifest, the link id, the epoch and the document id', async () => {
		const { gateway, asked } = recording();
		const w = world(undefined, { gateway });
		const s = await send(w, [{ name: 'hello.txt', body: 'proof please' }]);
		const f = new DownloadFlow(w.source, s.docId, s.fragment);
		await f.open();
		await f.download();
		expect(f.state.phase).toBe('saved');
		expect(asked.length).toBeGreaterThan(0);

		const bytes = await w.gateway.docBytes(s.docId, 'envelope');
		const manifest = v2.decodeManifest(v2.decodeEnvelopeV2(bytes).manifestBytes);
		const published = new Set(manifest.leaves.map((l) => v2.toHex(l)));
		const link = manifest.links[0] as NonNullable<(typeof manifest.links)[number]>;
		for (const { req } of asked) {
			expect(req.kind).toBe('link');
			const proof = req.proof as { leaf: string; linkId: string; epoch: number; docId: string };
			expect(proof.leaf).toMatch(/^[0-9a-f]{64}$/);
			expect(published.has(proof.leaf)).toBe(true); // the gateway can find it in the manifest's tree
			expect(proof.linkId).toBe(v2.toHex(link.linkId));
			expect(proof.linkId).toMatch(/^[0-9a-f]{32}$/);
			expect(proof.epoch).toBe(0);
			expect(proof.docId).toBe(s.docId);
		}
		// every request for this link names the same leaf
		expect(new Set(asked.map((a) => (a.req.proof as { leaf: string }).leaf)).size).toBe(1);
	});

	it('a passphrase link sends a leaf too (the leaf is of the link, whatever its mode)', async () => {
		const { gateway, asked } = recording();
		const w = world(undefined, { gateway });
		const s = await send(w, [{ name: 'secret.txt', body: 'locked' }], { passphrase: true });
		const f = new DownloadFlow(w.source, s.docId, s.fragment);
		await f.open();
		await f.submitPassword(s.passphrase as string);
		expect(f.state.phase).toBe('ready');
		const bytes = await w.gateway.docBytes(s.docId, 'envelope');
		const manifest = v2.decodeManifest(v2.decodeEnvelopeV2(bytes).manifestBytes);
		const published = new Set(manifest.leaves.map((l) => v2.toHex(l)));
		expect(asked.length).toBeGreaterThan(0);
		for (const { req } of asked)
			expect(published.has((req.proof as { leaf: string }).leaf)).toBe(true);
	});
});
