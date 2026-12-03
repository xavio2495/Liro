// A send that is given up after someone may have been asked to publish it. With the real people engine and a signer double:
// where the signer's answer shows nothing was broadcast the files are deleted; where it leaves that open the person is told.
import { GatewayError, mockGateway } from '@liro/gateway-client';
import { describe, expect, it, vi } from 'vitest';
import { BridgeClient } from '../src/lib/bridge/client.ts';
import { sendErrors } from '../src/lib/copy/strings.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import { peopleEngine } from '../src/lib/send/peopleEngine.ts';
import { kvResumeStore, memoryKV, type ResumeStore } from '../src/lib/send/resumeStore.ts';
import { bridgeDouble, CODE, type Route } from './support/bridgeDouble.ts';
import { signerWorld } from './support/signerWorld.ts';
import { noSleep, text } from './support/world.ts';

const refuse =
	(code: string, status = 409): Route =>
	() => ({ status, error: { code, message: code } });

async function make(o: { resume?: ResumeStore; keepInner?: ReturnType<typeof shared> } = {}) {
	const s = o.keepInner ?? shared();
	const d = bridgeDouble({ address: s.w.senderAddr, routes: s.w.routes });
	const bridge = new BridgeClient({ base: 'http://127.0.0.1:7777', origin: d.origin, fetch: d.f });
	await bridge.pair(CODE);
	const engine = peopleEngine({
		bridge,
		room: s.w.room,
		recipients: [s.w.card],
		gateway: s.gateway,
		views: s.w.chain,
		sleep: noSleep,
		pollMs: 1,
		maxPolls: 2
	});
	const flow = new SendFlow({
		gateway: s.gateway,
		engine,
		cursor: memoryCursor(),
		sleep: noSleep,
		...(o.resume ? { resume: o.resume } : {})
	});
	await flow.init();
	return { ...s, flow };
}

function shared() {
	const w = signerWorld();
	const gateway = mockGateway({ config: { partSize: 64 * 1024 } });
	const deleted: string[] = [];
	const del = gateway.deleteBlob.bind(gateway);
	gateway.deleteBlob = async (id, token) => {
		await del(id, token);
		deleted.push(id);
	};
	// as the service does it: a closed upload is no longer there to stop
	const closed = new Set<string>();
	const complete = gateway.completeUpload.bind(gateway);
	gateway.completeUpload = async (id, cap, body) => {
		const done = await complete(id, cap, body);
		closed.add(id);
		return done;
	};
	const abort = gateway.abortUpload.bind(gateway);
	gateway.abortUpload = async (id, cap) => {
		if (closed.has(id)) throw new GatewayError('CONFLICT', 'upload is already completed', 409);
		return abort(id, cap);
	};
	const anchor = w.routes['/v2/anchor'] as Route;
	return { w, gateway, deleted, anchor };
}

async function send(w: Awaited<ReturnType<typeof make>>) {
	if (w.flow.state.files.length === 0) {
		w.flow.addFiles([{ name: 'a.txt', size: 3, read: async () => text('abc') }]);
		w.flow.setMode('people');
		w.flow.addPerson('Member');
	}
	await w.flow.send();
}

describe('a send the signer did not broadcast', () => {
	for (const code of ['CONFIRM_REFUSED', 'SEND_NOT_ALLOWED', 'RATE_LIMITED']) {
		it(`${code}: a change deletes its files and says nothing about an earlier send`, async () => {
			const w = await make();
			w.w.routes['/v2/anchor'] = refuse(code);
			await send(w);
			expect(w.flow.state.error?.kind).toBe('notRecorded');
			expect(w.deleted).toEqual([]);
			w.flow.setMessage('changed');
			await vi.waitFor(() => expect(w.deleted.length).toBeGreaterThan(1));
			expect(w.flow.state.earlier).toEqual([]);
		});
	}
});

describe('a send that may have been broadcast', () => {
	it('is left in storage and named; the chain can be asked, and its files deleted on request', async () => {
		const w = await make();
		// the signer broadcast and the answer was lost on the way
		w.w.routes['/v2/anchor'] = async (b, m) => {
			await w.anchor(b, m);
			return { status: 502, error: { code: 'NETWORK_UNAVAILABLE', message: 'lost' } };
		};
		await send(w);
		expect(w.flow.state.error?.kind).toBe('notRecorded');
		w.flow.setMessage('changed');
		expect(w.flow.state.earlier).toHaveLength(1);
		const id = w.flow.state.earlier[0]?.docId as string;
		expect(w.flow.state.earlier[0]).toMatchObject({ chain: 'unchecked', files: 'kept' });
		expect(w.deleted).toEqual([]);
		await w.flow.checkEarlier(id);
		expect(w.flow.state.earlier[0]?.chain).toBe('recorded');
		await w.flow.deleteEarlier(id);
		expect(w.flow.state.earlier[0]?.files).toBe('deleted');
		expect(w.deleted.length).toBeGreaterThan(1);
	});

	it('stays named when a later try of the same send is refused', async () => {
		const w = await make();
		w.w.routes['/v2/anchor'] = refuse('NETWORK_UNAVAILABLE', 502);
		await send(w);
		w.w.routes['/v2/anchor'] = refuse('CONFIRM_REFUSED', 403);
		await w.flow.send();
		w.flow.setMessage('changed');
		expect(w.flow.state.earlier).toHaveLength(1);
		await w.flow.checkEarlier(w.flow.state.earlier[0]?.docId as string);
		expect(w.flow.state.earlier[0]?.chain).toBe('absent');
		expect(w.deleted).toEqual([]);
	});

	it('is named when cancelled while the signer is being asked', async () => {
		const w = await make();
		let release!: () => void;
		let asked!: () => void;
		const seen = new Promise<void>((r) => (asked = r));
		w.w.routes['/v2/anchor'] = async (b, m) => {
			asked();
			await new Promise<void>((r) => (release = r));
			return w.anchor(b, m);
		};
		const going = send(w);
		await seen;
		const cancelled = w.flow.cancel();
		release();
		await Promise.all([going, cancelled]);
		expect(w.flow.state.phase).toBe('ready');
		expect(w.flow.state.result).toBeNull();
		expect(w.flow.state.earlier).toHaveLength(1);
		expect(w.deleted).toEqual([]);
	});
});

describe('a signer that was restarted or changed', () => {
	it('says so, and the next Send seals again without anything being changed', async () => {
		const w = await make();
		w.w.routes['/v2/anchor'] = refuse('NOT_SIGNED_HERE');
		await send(w);
		expect(w.flow.state.error?.message).toBe(sendErrors.signerForgot);
		await vi.waitFor(() => expect(w.deleted.length).toBeGreaterThan(1));
		w.w.routes['/v2/anchor'] = w.anchor;
		await w.flow.send();
		expect(w.flow.state.phase).toBe('done');
		expect(w.w.calls.filter((c) => c === 'begin')).toHaveLength(2);
		expect(w.flow.state.earlier).toEqual([]);
	});
});

describe('a kept send, across a reload', () => {
	for (const [code, published] of [
		['CONFIRM_REFUSED', false],
		['NETWORK_UNAVAILABLE', true]
	] as const) {
		it(`remembers after ${code} whether it may be recorded, and discarding it acts on that`, async () => {
			const kv = memoryKV();
			const store = () => ({ ...kvResumeStore(kv), canHold: async () => true });
			const s = shared();
			const first = await make({ keepInner: s, resume: store() });
			s.w.routes['/v2/anchor'] = refuse(code);
			await send(first);
			expect((await store().load())?.published).toBe(published);
			const again = await make({ keepInner: s, resume: store() });
			expect(again.flow.state.resumable).not.toBeNull();
			await again.flow.discardSaved();
			expect(again.flow.state.earlier).toHaveLength(published ? 1 : 0);
			expect(s.deleted.length > 0).toBe(!published);
		});
	}
});
