// A held send is published only for the people and the room it names, and only while the screen shows exactly those; and
// the signer is asked only once the browser has noted that the send may come to be recorded.
import { mockGateway } from '@liro/gateway-client';
import { readFileSync } from 'node:fs';
import { v2 } from '@liro/envelope';
import { describe, expect, it } from 'vitest';
import { BridgeClient } from '../src/lib/bridge/client.ts';
import { sendErrors } from '../src/lib/copy/strings.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import { sameAsSealed } from '../src/lib/send/followSetup.ts';
import { peopleEngine } from '../src/lib/send/peopleEngine.ts';
import type { PeopleSetup } from '../src/lib/send/peopleSetup.ts';
import { kvResumeStore, memoryKV, type ResumeStore } from '../src/lib/send/resumeStore.ts';
import { bridgeDouble, CODE, type Route } from './support/bridgeDouble.ts';
import { signerWorld } from './support/signerWorld.ts';
import { noSleep, text } from './support/world.ts';

async function make(o: { resume?: ResumeStore } = {}) {
	const w = signerWorld();
	const asked = { n: 0 };
	const anchor = w.routes['/v2/anchor'] as Route;
	w.routes['/v2/anchor'] = (b, m) => {
		asked.n++;
		return anchor(b, m);
	};
	const d = bridgeDouble({ address: w.senderAddr, routes: w.routes });
	const bridge = new BridgeClient({ base: 'http://127.0.0.1:7777', origin: d.origin, fetch: d.f });
	await bridge.pair(CODE);
	const gateway = mockGateway({ config: { partSize: 64 * 1024 } });
	const setUp = { room: w.room, recipients: [w.card] };
	const engineFor = () =>
		peopleEngine({
			bridge,
			room: setUp.room,
			recipients: setUp.recipients,
			gateway,
			views: w.chain,
			sleep: noSleep,
			pollMs: 1,
			maxPolls: 2
		});
	// as the page does it: the engine is made from whatever is set up at the moment of each step
	const flow = new SendFlow({
		gateway,
		engine: {
			needsRecord: true,
			seal: (r, s, p) => engineFor().seal(r, s, p),
			record: (a, b, c) => engineFor().record(a, b, c)
		},
		cursor: memoryCursor(),
		sleep: noSleep,
		...(o.resume ? { resume: o.resume } : {})
	});
	await flow.init();
	const send = async () => {
		flow.addFiles([{ name: 'a.txt', size: 3, read: async () => text('abc') }]);
		flow.setMode('people');
		flow.addPerson('Member');
		await flow.send();
	};
	return { w, flow, setUp, asked, anchor, send };
}

describe('a held send', () => {
	it('names whom and which room it was sealed for, from the cards sealed', async () => {
		const t = await make();
		t.w.routes['/v2/anchor'] = () => ({
			status: 403,
			error: { code: 'CONFIRM_REFUSED', message: 'no' }
		});
		await t.send();
		const card = v2.decodeCardV2(t.w.card);
		expect(t.flow.state.sealedFor?.people).toEqual([
			{ account: card.account, name: card.displayName || null }
		]);
		expect(t.flow.state.sealedFor?.room).toBe(v2.toHex(t.w.room));
	});

	for (const [what, change] of [
		['another room', (u: { room: Uint8Array }) => (u.room = new Uint8Array(32).fill(7))],
		['other people', (u: { recipients: Uint8Array[] }) => (u.recipients = [signerWorld().card])],
		[
			'one person more',
			(u: { recipients: Uint8Array[] }) => (u.recipients = [...u.recipients, signerWorld().card])
		]
	] as const) {
		it(`is not published by the engine while ${what} is set up, and the signer is not asked`, async () => {
			const t = await make();
			t.w.routes['/v2/anchor'] = () => ({
				status: 403,
				error: { code: 'CONFIRM_REFUSED', message: 'no' }
			});
			await t.send();
			const kept = { room: t.setUp.room, recipients: t.setUp.recipients };
			let asked = 0;
			t.w.routes['/v2/anchor'] = (b, m) => (asked++, t.anchor(b, m));
			change(t.setUp);
			await t.flow.send();
			expect(t.flow.state.error?.message).toBe(sendErrors.notAsSealed);
			expect(asked).toBe(0);
			Object.assign(t.setUp, kept);
			await t.flow.send();
			expect(t.flow.state.phase).toBe('done');
			expect(asked).toBe(1);
		});
	}

	it('matches a setup only when the cards are exactly its people and the room is its room', () => {
		const sealedFor = {
			people: [
				{ account: 'qor1a', name: null },
				{ account: 'qor1b', name: null }
			],
			room: 'ab'.repeat(32)
		};
		const setup = (accounts: string[], room: number | null) =>
			({
				cards: accounts.map((account) => ({ account })),
				room: room === null ? null : new Uint8Array(32).fill(room)
			}) as unknown as PeopleSetup;
		expect(sameAsSealed(setup(['qor1b', 'qor1a'], 0xab), sealedFor)).toBe(true);
		for (const [accounts, room] of [
			[['qor1a'], 0xab],
			[['qor1a', 'qor1b', 'qor1c'], 0xab],
			[['qor1a', 'qor1c'], 0xab],
			[['qor1a', 'qor1b'], 0xcd],
			[['qor1a', 'qor1b'], null],
			[[], 0xab]
		] as Array<[string[], number | null]>)
			expect(sameAsSealed(setup(accounts, room), sealedFor), `${accounts} ${room}`).toBe(false);
	});
});

describe('a finished send', () => {
	it('names as its recipients the accounts it was sealed for, whatever else the screen held', async () => {
		const t = await make();
		t.flow.addFiles([{ name: 'a.txt', size: 3, read: async () => text('abc') }]);
		t.flow.setMode('people');
		t.flow.addPerson('Member');
		// a name left over on the screen, for which nothing was sealed
		t.flow.addPerson('qor1leftover');
		await t.flow.send();
		expect(t.flow.state.phase).toBe('done');
		expect(t.flow.state.result?.sentTo).toEqual([v2.decodeCardV2(t.w.card).account]);
	});

	it('the share dialog is given that list, not the screen’s', () => {
		const screen = readFileSync(
			new URL('../src/lib/components/SendScreen.svelte', import.meta.url),
			'utf8'
		);
		expect(screen).toContain('people: s.result.sentTo.map(');
		expect(screen).not.toMatch(/people: s\.people\.map\(/);
	});
});

describe('noting that a send may be recorded', () => {
	it('asks the signer nothing when the note cannot be written, and a later try goes through', async () => {
		const store = kvResumeStore(memoryKV());
		let broken = true;
		const resume: ResumeStore = {
			...store,
			canHold: async () => true,
			setPublished: async (p) => {
				if (broken) throw new Error('quota');
				await store.setPublished?.(p);
			}
		};
		const t = await make({ resume });
		await t.send();
		expect(t.flow.state.error?.message).toBe(sendErrors.notMarked);
		expect(t.asked.n).toBe(0);
		t.flow.setMessage('changed');
		expect(t.flow.state.earlier).toEqual([]);
		broken = false;
		await t.flow.send();
		expect(t.flow.state.phase).toBe('done');
		expect(t.asked.n).toBe(1);
	});
});
