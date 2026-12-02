import { v2 } from '@liro/envelope';
import { describe, expect, it } from 'vitest';
import { BridgeClient } from '../src/lib/bridge/client.ts';
import { mockGateway } from '@liro/gateway-client';
import {
	DifferentVersionRecorded,
	NotConfirmed,
	peopleEngine
} from '../src/lib/send/peopleEngine.ts';
import { bridgeDouble, CODE } from './support/bridgeDouble.ts';
import { hex, run, signerWorld } from './support/signerWorld.ts';

describe('sending to people through the signer: seal, upload, register, anchor, confirm', () => {
	it('end to end: the signer seals and anchors, the page uploads, registers and confirms on the chain', async () => {
		const { w, flow, gateway, waiting } = await run();
		expect(flow.state.error).toBeNull();
		expect(flow.state.phase).toBe('done');
		expect(w.calls).toEqual(['begin', 'finish', 'anchor']);
		expect(waiting).toEqual(['seal', 'anchor']); // the person is asked twice, in that order
		const r = flow.state.result as NonNullable<typeof flow.state.result>;
		const docId = /^\/d\/([0-9a-f]{64})$/.exec(r.path)?.[1] as string;
		// the chain holds exactly what the gateway was told about
		const onChain = await w.chain.getDocument(w.room, v2.fromHex(docId));
		expect(onChain.status & 0x0f).not.toBe(0);
		const res = await gateway.resolveDoc(docId);
		expect(res.epochs.length).toBe(1);
		expect(res.epochs[0]?.epoch).toBe(0);
		expect(hex(onChain.manifestHash)).toBe(
			(res.epochs[0] as { manifestHash: string }).manifestHash
		);
	});

	it('registers the verifier of the signer for the members, not a hash of anything the page made up', async () => {
		const { w, inits } = await run();
		expect(inits.length).toBe(1);
		for (const b of inits[0]?.blobs ?? []) {
			expect(b.fetchVerifiers).toEqual([{ kind: 'member', id: 'm', h: w.verifier }]);
		}
	});

	it('refuses to go on when the signer gives no member verifier: nothing is uploaded and nothing is anchored', async () => {
		const { w, flow, inits } = await run({ noVerifier: true });
		expect(flow.state.phase).toBe('error');
		expect(flow.state.error?.message).toMatch(/did not give the storage service/);
		expect(inits.length).toBe(0);
		expect(w.calls).toEqual(['begin', 'finish']); // no anchor
	});

	it('a link-less result: no fragment, the people it was sent to open it from their own signer', async () => {
		const { flow } = await run();
		const r = flow.state.result as NonNullable<typeof flow.state.result>;
		expect(r.path).toMatch(/^\/d\/[0-9a-f]{64}$/);
	});

	it('the signer saying "pending" is waited for on the chain, and its "true" is not taken without the chain', async () => {
		const pending = await run({ anchorAnswer: 'pending' });
		expect(pending.flow.state.phase).toBe('done');
		const liar = await run({ landAnchor: false });
		expect(liar.flow.state.phase).toBe('error'); // says true, the chain shows nothing
		expect(liar.flow.state.error).toBeTruthy();
	});

	it('refuses to call it recorded when the chain holds a different version', async () => {
		const a = await run({ otherHash: true });
		expect(a.flow.state.phase).toBe('error');
		const b = await run({ anchorAnswer: false, landAnchor: false });
		expect(b.flow.state.phase).toBe('error');
	});

	it('has typed errors for the two ways it can end short', () => {
		expect(new DifferentVersionRecorded().message).toMatch(/different version/i);
		expect(new NotConfirmed().message).toMatch(/not confirmed on QoreChain/);
	});

	it('refuses to send with nobody chosen, and a link send is not its job', async () => {
		const w = signerWorld();
		const d = bridgeDouble({ address: w.senderAddr, routes: w.routes });
		const bridge = new BridgeClient({
			base: 'http://127.0.0.1:7777',
			origin: d.origin,
			fetch: d.f
		});
		await bridge.pair(CODE);
		const gateway = mockGateway({});
		const mk = (recipients: Uint8Array[]) =>
			peopleEngine({ bridge, room: w.room, recipients, gateway, views: w.chain });
		const req = {
			files: [{ name: 'a', size: 1, read: async () => new Uint8Array(1) }],
			mode: 'people' as const,
			people: ['x'],
			ttlDays: 7,
			downloadLimit: null
		};
		await expect(mk([]).seal(req)).rejects.toThrow(/at least one recipient/);
		await expect(mk([w.card]).seal({ ...req, mode: 'link' })).rejects.toThrow(/sends to people/);
		expect(w.calls).toEqual([]); // nothing was asked of the signer
	});
});
