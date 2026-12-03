// dev-4's probes of "a change after a failed send reaches what is sent". A test marked `it.fails` pins a gap: it states
// what should hold and does not yet; flip it to `it` when it is fixed.
//
// The room-and-card hook lives inside SendScreen.svelte. It is run here as it is written: its block is cut out of the
// component's source and given a real PeopleSetup and a real SendFlow, so a change to the block is what gets tested.
import { v2 } from '@liro/envelope';
import { mockGateway } from '@liro/gateway-client';
import { mldsa87 } from '@qorechain/pqc';
import { generateSealKeys, recipientCardText } from '@qorechain/qoreseal';
import { addressFromBytes } from '@qorechain/qoresign';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { mockEngine, type SendEngine, type SendRequest } from '../src/lib/send/engine.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import { PeopleSetup } from '../src/lib/send/peopleSetup.ts';
import type { ResumedSend, ResumeStore } from '../src/lib/send/resumeStore.ts';
import type { SignerSession } from '../src/lib/send/signerSession.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const T = BigInt(Math.floor(Date.now() / 1000));
const ROOM = 'ab'.repeat(32);

function person() {
	const kp = mldsa87.keygen();
	const address = addressFromBytes(rnd(20)).bech32;
	const card = (seq: bigint) => {
		const keys = generateSealKeys();
		const kemKeyId = new Uint8Array(createHash('sha3-256').update(keys.mlkemPublicKey).digest());
		return v2.encodeCardV2(
			v2.signCardV2(kp.secretKey, {
				account: address,
				chainId: 'qorechain-diana',
				evmChainId: 9800,
				cardText: recipientCardText({
					chainId: 'qorechain-diana',
					address,
					mlkemKeySha3: hex(kemKeyId),
					x25519PublicKey: hex(keys.x25519PublicKey as Uint8Array),
					issuedAt: '2026-12-01T00:00:00Z'
				}),
				kemKeyId,
				kemRegisteredHeight: 1n,
				issuedAt: T - 100n,
				expiresAt: T + 86_400n,
				seq,
				displayName: 'Alice'
			})
		);
	};
	return { address, card };
}
const alice = person();

/** A signer session that pairs when told to, and says so to whoever listens. */
function signer() {
	const listeners = new Set<() => void>();
	const s = {
		state: { phase: 'idle', address: null as string | null },
		bridge: null,
		subscribe(f: () => void) {
			listeners.add(f);
			return () => listeners.delete(f);
		},
		pair() {
			s.state = { phase: 'paired', address: 'qor1sender' };
			for (const f of listeners) f();
		},
		poke() {
			for (const f of listeners) f();
		}
	};
	return s;
}

/** The component's hook, cut from its source and run over a real setup and a real flow. */
function attachScreenHook(people: PeopleSetup, flow: SendFlow) {
	const source = readFileSync(
		new URL('../src/lib/components/SendScreen.svelte', import.meta.url),
		'utf8'
	);
	const from = source.indexOf('// the cards chosen are the people of the send');
	const end = 'const offSetup = people.subscribe(syncPeople);';
	const to = source.indexOf(end);
	if (from < 0 || to < from) throw new Error('the room and card hook has moved: update this test');
	const block = source.slice(from, to + end.length);
	new Function('people', 'flow', `let setupVersion = 0;\n${block}`)(people, flow);
}

const file = (name: string) => ({ name, size: 10 });

async function screen(o: { resume?: ResumeStore; gateway?: ReturnType<typeof mockGateway> } = {}) {
	const gateway = o.gateway ?? mockGateway({ config: { partSize: 64 * 1024 } });
	const session = signer();
	const people = new PeopleSetup({
		session: session as unknown as SignerSession,
		chainId: 'qorechain-diana',
		hasRealGateway: true,
		views: {} as never
	});
	const mock = mockEngine({ maxMockBytes: 1000 });
	const net = { down: false, recordFails: false };
	const sealed: SendRequest[] = [];
	let recorded = 0;
	const put = gateway.putPart.bind(gateway);
	gateway.putPart = async (req, bytes) => {
		if (net.down) throw new TypeError('down');
		return put(req, bytes);
	};
	const engine: SendEngine = {
		needsRecord: true,
		seal: async (req, signal, spool) => {
			sealed.push({ ...req, files: [...req.files], people: [...req.people] });
			return mock.seal(req, signal, spool);
		},
		record: async (s, signal, ctx) => {
			// as the real people engine: recording needs the signer, the room and the cards
			if (net.recordFails || !people.ready) throw new Error('This send is not set up.');
			recorded++;
			return mock.record(s, signal, ctx);
		}
	};
	const flow = new SendFlow({
		gateway,
		engine,
		cursor: memoryCursor(),
		sleep: async () => {},
		...(o.resume ? { resume: o.resume } : {})
	});
	attachScreenHook(people, flow);
	await flow.init();
	return { flow, people, session, net, sealed, gateway, recorded: () => recorded };
}

/** A people send, fully set up, that stops during the upload. */
async function stoppedPeopleSend() {
	const w = await screen();
	w.session.pair();
	w.people.setRoom(ROOM);
	w.flow.setMode('people');
	expect(w.people.addCard(alice.card(1n))).toBeNull();
	w.flow.addFiles([file('a.txt')]);
	w.net.down = true;
	await w.flow.send();
	expect(w.flow.state.phase).toBe('error');
	w.net.down = false;
	return w;
}

describe('the screen’s room and card hook', () => {
	it('signer news that changes neither the room nor a card keeps what was sealed, and the retry finishes', async () => {
		const w = await stoppedPeopleSend();
		w.session.pair();
		w.session.poke();
		w.people.setWaiting('anchor');
		w.people.setWaiting(null);
		w.people.setRoom(`0x${ROOM.toUpperCase()}`);
		expect(w.flow.state.phase).toBe('error');
		await w.flow.send();
		expect(w.flow.state.phase).toBe('done');
		expect(w.sealed).toHaveLength(1);
	});

	it('another room drops what was sealed', async () => {
		const w = await stoppedPeopleSend();
		w.people.setRoom('cd'.repeat(32));
		expect(w.flow.state.error).toBeNull();
		await w.flow.send();
		expect(w.flow.state.phase).toBe('done');
		expect(w.sealed).toHaveLength(2);
	});

	it('a newer card for the same person drops what was sealed', async () => {
		const w = await stoppedPeopleSend();
		w.people.removeCard(alice.address);
		expect(w.people.addCard(alice.card(2n))).toBeNull();
		expect(w.flow.state.people).toEqual([alice.address]);
		await w.flow.send();
		expect(w.sealed).toHaveLength(2);
	});

	it('a removed card is a removed person, and another one is sealed in instead', async () => {
		const w = await stoppedPeopleSend();
		const bob = person();
		w.people.removeCard(alice.address);
		w.people.addCard(bob.card(1n));
		await w.flow.send();
		expect(w.sealed).toHaveLength(2);
		expect(w.sealed[1]?.people).toEqual([bob.address]);
	});
});

/** A send to Alice that the browser kept, sealed and not yet uploaded. */
async function keptSend(upload: boolean) {
	const gateway = mockGateway({ config: { partSize: 64 * 1024 } });
	const sealed = await mockEngine({ maxMockBytes: 1000 }).seal({
		files: [file('a.txt')],
		mode: 'people',
		people: [alice.address],
		ttlDays: 7,
		downloadLimit: null
	});
	let kept: ResumedSend | null = {
		// a real engine keeps what recording needs; a kept send without it is thrown away as too old
		sealed: { ...sealed, record: { epoch: 0 } },
		request: {
			mode: 'people',
			people: [alice.address],
			ttlDays: 7,
			downloadLimit: null,
			message: '',
			files: [file('a.txt')]
		},
		upload: upload ? { uploadId: 'gone', uploadCap: 'gone', blobs: [] } : null,
		savedAt: 0
	};
	const resume = {
		load: async () => kept,
		clear: async () => void (kept = null),
		canHold: async () => false,
		setUpload: async () => {}
	} as unknown as ResumeStore;
	return { gateway, resume, stillKept: () => kept !== null };
}

describe('a send the browser kept', () => {
	it('set up first and continued afterwards, is finished without sealing again', async () => {
		const k = await keptSend(false);
		const w = await screen(k);
		w.session.pair();
		w.people.setRoom(ROOM);
		w.people.addCard(alice.card(1n));
		await w.flow.continueSaved();
		expect(w.flow.state.phase).toBe('done');
		expect(w.sealed).toHaveLength(0);
	});

	// "Continue" is offered before anything is connected. It uploads, cannot record without the signer, and the moment the
	// signer connects the hook removes the saved people (no card is loaded yet), which now throws the kept send away.
	it.fails('continued first and set up afterwards, is still there to be finished', async () => {
		const k = await keptSend(false);
		const w = await screen(k);
		await w.flow.continueSaved();
		expect(w.flow.state.error?.kind).toBe('notRecorded');
		w.session.pair();
		w.people.setRoom(ROOM);
		w.people.addCard(alice.card(1n));
		await w.flow.send();
		expect(w.flow.state.phase).toBe('done');
		expect(w.sealed).toHaveLength(0);
	});
});

describe('the flow around a failure', () => {
	it('an unchanged retry after "not recorded" finishes without sealing again', async () => {
		const w = await stoppedPeopleSend();
		w.net.recordFails = true;
		await w.flow.send();
		expect(w.flow.state.error?.kind).toBe('notRecorded');
		w.net.recordFails = false;
		await w.flow.send();
		expect(w.flow.state.phase).toBe('done');
		expect(w.sealed).toHaveLength(1);
		expect(w.recorded()).toBe(1);
	});

	/** Lets the service do one call and holds its answer until released, as a slow network would. */
	function gate<K extends 'initUpload' | 'completeUpload' | 'uploadStatus'>(
		gateway: ReturnType<typeof mockGateway>,
		name: K
	) {
		let release!: () => void;
		let reached!: () => void;
		const held = new Promise<void>((r) => (release = r));
		const seen = new Promise<void>((r) => (reached = r));
		const calls = { n: 0 };
		const real = (gateway[name] as (...a: unknown[]) => Promise<unknown>).bind(gateway);
		(gateway as unknown as Record<string, unknown>)[name] = async (...a: unknown[]) => {
			const first = ++calls.n === 1;
			const answer = await real(...a).catch((e: unknown) => {
				if (first) reached();
				throw e;
			});
			if (first) {
				reached();
				await held;
			}
			return answer;
		};
		return { release, seen, calls };
	}

	// cancelled while the upload was being opened: the answer arrives afterwards and is kept, so the next send, of whatever
	// is chosen then, goes into the upload that was opened for the cancelled one (its verifiers, delete token and limits)
	it.fails(
		'after a cancel while the upload was being opened, the next send opens its own',
		async () => {
			const gateway = mockGateway({ config: { partSize: 64 * 1024 } });
			const g = gate(gateway, 'initUpload');
			const w = await screen({ gateway });
			w.flow.addFiles([file('a.txt')]);
			const first = w.flow.send();
			await g.seen;
			const cancelled = w.flow.cancel();
			g.release();
			await Promise.all([first, cancelled]);
			w.flow.setMessage('something else');
			await w.flow.send();
			expect(g.calls.n).toBe(2);
		}
	);

	it.fails(
		'a cancel while the upload is being closed leaves the page ready, and records nothing',
		async () => {
			const gateway = mockGateway({ config: { partSize: 64 * 1024 } });
			const g = gate(gateway, 'completeUpload');
			const w = await screen({ gateway });
			w.flow.addFiles([file('a.txt')]);
			w.net.recordFails = true;
			const first = w.flow.send();
			await g.seen;
			const cancelled = w.flow.cancel();
			g.release();
			await Promise.all([first, cancelled]);
			expect(w.flow.state.phase).toBe('ready');
		}
	);

	// continuing asks the service about the old upload first; a file chosen during that wait is overwritten without a word
	it.fails(
		'a file chosen while a kept send is being picked up is not silently dropped',
		async () => {
			const k = await keptSend(true);
			const g = gate(k.gateway, 'uploadStatus');
			const w = await screen(k);
			const going = w.flow.continueSaved();
			await g.seen;
			w.flow.addFiles([file('new.txt')]);
			g.release();
			await going;
			const listed = w.flow.state.files.map((f) => f.name);
			expect(listed.includes('new.txt') || w.flow.state.fileError !== null).toBe(true);
		}
	);
});
