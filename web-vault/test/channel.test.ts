import { describe, expect, it } from 'vitest';
import { openDoor } from '../src/lib/channel.ts';
import { PROTOCOL_VERSION } from '../src/lib/messages.ts';
import { memoryStore } from '../src/lib/store.ts';
import { VaultService } from '../src/lib/service.ts';
import { Vault } from '../src/lib/vault.ts';
import { fakeAuth } from './support/auth.ts';
import { document } from './support/doc.ts';
import { rnd } from './support/signerSide.ts';

const APP = 'https://app.example';
const NOW = 1_800_000_000;

async function setup(over: { appOrigin?: string | undefined; opener?: unknown } = {}) {
	const opener = { id: 'opener' };
	const target = new EventTarget();
	const sent: { message: unknown; origin: string; transfer: Transferable[] }[] = [];
	const source = {
		postMessage: (message: unknown, origin: string, transfer: Transferable[]) =>
			sent.push({ message, origin, transfer })
	};
	const vault = new Vault({
		auth: fakeAuth().auth,
		store: memoryStore(),
		origin: 'https://vault.example',
		now: () => NOW
	});
	const d = await document(rnd(32));
	const service = new VaultService({
		vault,
		chain: async () => d.chainCtx,
		approve: async () => true,
		now: () => NOW
	});
	const stop = openDoor({
		appOrigin: 'appOrigin' in over ? over.appOrigin : APP,
		opener: 'opener' in over ? over.opener : opener,
		service,
		target
	});
	// a plain Event carrying the fields of a window message: Node's MessageEvent insists on a MessagePort source
	const hello = (init: { origin?: string; src?: unknown; data?: unknown } = {}) =>
		target.dispatchEvent(
			Object.assign(new Event('message'), {
				origin: init.origin ?? APP,
				source: init.src ?? opener,
				data: init.data ?? { type: 'hello', version: PROTOCOL_VERSION }
			})
		);
	return { hello, sent, source, opener, stop, target };
}

// the fake source must be the opener for the check to pass: give the opener a postMessage
const withSource = async (over: Parameters<typeof setup>[0] = {}) => {
	const s = await setup(over);
	return s;
};

describe('the door', () => {
	it('answers a hello from the app origin and the opener with a ready message and a port, and nobody else', async () => {
		const s = await withSource();
		const recorded: { message: unknown; origin: string; transfer: Transferable[] }[] = [];
		(s.opener as { postMessage?: unknown }).postMessage = (
			m: unknown,
			o: string,
			t: Transferable[]
		) => recorded.push({ message: m, origin: o, transfer: t });
		s.hello();
		expect(recorded).toHaveLength(1);
		expect(recorded[0]?.message).toEqual({ type: 'ready', version: PROTOCOL_VERSION });
		expect(recorded[0]?.origin).toBe(APP);
		expect(recorded[0]?.transfer).toHaveLength(1);
		// wrong origin, wrong source, wrong version: no answer
		s.hello({ origin: 'https://evil.example' });
		s.hello({ src: { other: 1 } });
		s.hello({ data: { type: 'hello', version: 99 } });
		expect(recorded).toHaveLength(1);
		s.stop();
	});

	it('a door with no app origin, or no opener, is shut', async () => {
		for (const over of [{ appOrigin: undefined }, { opener: null }]) {
			const s = await setup(over);
			const recorded: unknown[] = [];
			(s.opener as { postMessage?: unknown }).postMessage = (m: unknown) => recorded.push(m);
			s.hello();
			expect(recorded).toHaveLength(0);
			s.stop();
		}
	});

	it('requests travel on the port, are answered with their id, and a bad one is refused without reaching the vault', async () => {
		const s = await withSource();
		let port: MessagePort | undefined;
		(s.opener as { postMessage?: unknown }).postMessage = (
			_m: unknown,
			_o: string,
			t: Transferable[]
		) => (port = t[0] as MessagePort);
		s.hello();
		expect(port).toBeDefined();
		const p = port as MessagePort;
		const next = () => new Promise<unknown>((resolve) => (p.onmessage = (e) => resolve(e.data)));
		let answer = next();
		p.postMessage({ id: 7, type: 'status' });
		expect(await answer).toMatchObject({
			id: 7,
			ok: true,
			type: 'status',
			result: { state: 'none' }
		});
		answer = next();
		p.postMessage({ id: 8, type: 'launch-missiles' });
		expect(await answer).toMatchObject({ id: 8, ok: false, code: 'BAD_REQUEST' });
		answer = next();
		p.postMessage('not even an object');
		expect(await answer).toMatchObject({ id: -1, ok: false, code: 'BAD_REQUEST' });
		p.close();
		s.stop();
	});

	it('a second hello replaces the channel and stopping closes it', async () => {
		const s = await withSource();
		const ports: MessagePort[] = [];
		(s.opener as { postMessage?: unknown }).postMessage = (
			_m: unknown,
			_o: string,
			t: Transferable[]
		) => ports.push(t[0] as MessagePort);
		s.hello();
		s.hello();
		expect(ports).toHaveLength(2);
		s.stop();
		s.hello();
		expect(ports).toHaveLength(2); // stopped: no more answers
		for (const p of ports) p.close();
	});
});
