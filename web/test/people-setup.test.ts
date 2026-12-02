import { v2 } from '@liro/envelope';
import { mldsa87 } from '@qorechain/pqc';
import { generateSealKeys, recipientCardText } from '@qorechain/qoreseal';
import { addressFromBytes } from '@qorechain/qoresign';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { PeopleSetup } from '../src/lib/send/peopleSetup.ts';
import { SignerSession } from '../src/lib/send/signerSession.ts';
import { bridgeDouble, CODE } from './support/bridgeDouble.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const T = BigInt(Math.floor(Date.now() / 1000));
const ADDRESS = addressFromBytes(rnd(20)).bech32;

const session = () => {
	const d = bridgeDouble({ address: ADDRESS, routes: {} });
	return { s: new SignerSession({ origin: d.origin, fetch: d.f }), d };
};

describe('connecting to the signer', () => {
	it('starts, waits for the words, finishes, and holds the paired client', async () => {
		const { s } = session();
		const phases: string[] = [];
		s.subscribe((x) => phases.push(x.phase));
		expect(s.bridge).toBeNull(); // nothing may use the signer before it is paired
		await s.connect();
		expect(s.state.phase).toBe('needCode');
		expect(s.bridge).toBeNull();
		await s.submitCode(CODE);
		expect(s.state).toMatchObject({
			phase: 'paired',
			address: ADDRESS,
			network: 'diana',
			error: null
		});
		expect(s.bridge).not.toBeNull();
		expect(phases).toEqual(['starting', 'needCode', 'finishing', 'paired']);
	});

	it('words that are not eight words of the list can be typed again, and nothing went out', async () => {
		const { s, d } = session();
		await s.connect();
		const before = d.seen.length;
		await s.submitCode('not eight words');
		expect(s.state.phase).toBe('needCode');
		expect(s.state.error).toMatch(/eight words/);
		expect(d.seen.length).toBe(before);
		await s.submitCode(CODE);
		expect(s.state.phase).toBe('paired');
	});

	it('a wrong code the signer rejects can be typed again; an unrelated failure ends the pairing', async () => {
		const { s } = session();
		await s.connect();
		await s.submitCode('zoo zoo zoo zoo zoo zoo zoo zoo'); // eight valid words, not the code
		expect(s.state.phase).toBe('needCode');
		expect(s.state.error).toMatch(/wrong code/);
		await s.submitCode(CODE);
		expect(s.state.phase).toBe('paired');
		const down = new SignerSession({
			origin: 'https://app.example',
			fetch: (async () => {
				throw new TypeError('failed to fetch');
			}) as never
		});
		await down.connect();
		expect(down.state.phase).toBe('failed');
		expect(down.state.error).toMatch(/could not reach the signer/i);
	});

	it('refuses a port that is not a port, and lets go of the session on disconnect', async () => {
		const { s } = session();
		await s.connect(70_000);
		expect(s.state).toMatchObject({ phase: 'failed' });
		await s.connect();
		await s.submitCode(CODE);
		await s.disconnect();
		expect(s.state.phase).toBe('idle');
		expect(s.bridge).toBeNull();
	});
});

// ---- cards ---------------------------------------------------------------------------------------------------------------------
function card(chainId = 'qorechain-diana', name = 'Alice') {
	const kp = mldsa87.keygen();
	const a20 = rnd(20);
	const address = addressFromBytes(a20).bech32;
	const keys = generateSealKeys();
	const kemKeyId = new Uint8Array(createHash('sha3-256').update(keys.mlkemPublicKey).digest());
	const bytes = v2.encodeCardV2(
		v2.signCardV2(kp.secretKey, {
			account: address,
			chainId,
			evmChainId: 9800,
			cardText: recipientCardText({
				chainId,
				address,
				mlkemKeySha3: hex(kemKeyId),
				x25519PublicKey: hex(keys.x25519PublicKey as Uint8Array),
				issuedAt: '2026-12-01T00:00:00Z'
			}),
			kemKeyId,
			kemRegisteredHeight: 1n,
			issuedAt: T - 100n,
			expiresAt: T + 86_400n,
			seq: 1n,
			displayName: name
		})
	);
	return { address, bytes };
}
const setup = (o: { gateway?: boolean; views?: boolean } = {}) => {
	const { s } = session();
	return {
		s,
		p: new PeopleSetup({
			session: s,
			chainId: 'qorechain-diana',
			hasRealGateway: o.gateway ?? true,
			views: o.views === false ? null : { getDocument: async () => ({}) as never }
		})
	};
};

describe('what a send to people needs', () => {
	it('lists what is missing, in the order a person would do it, until nothing is', async () => {
		const { s, p } = setup();
		expect(p.blockers()).toEqual([
			'Connect your signer.',
			'Enter the room.',
			'Add a card for each person.'
		]);
		await s.connect();
		await s.submitCode(CODE);
		expect(p.blockers()).toEqual(['Enter the room.', 'Add a card for each person.']);
		expect(p.setRoom(`0x${'a6'.repeat(32)}`)).toBeNull();
		expect(p.room?.length).toBe(32);
		expect(p.blockers()).toEqual(['Add a card for each person.']);
		expect(p.addCard(card().bytes)).toBeNull();
		expect(p.blockers()).toEqual([]);
		expect(p.ready).toBe(true);
	});

	it('says plainly when the page has no storage service or no way to read the chain', () => {
		expect(setup({ gateway: false }).p.blockers()[0]).toMatch(/no storage service/);
		expect(setup({ views: false }).p.blockers()[0]).toMatch(/cannot read the chain/);
	});

	it('accepts a room id as 64 hex characters, with or without 0x, and nothing else', () => {
		const { p } = setup();
		expect(p.setRoom('a6'.repeat(32))).toBeNull();
		expect(p.setRoom(`0X${'A6'.repeat(32)}`)).toMatch(/64 hexadecimal/);
		expect(p.room).toBeNull();
		expect(p.setRoom('a6'.repeat(31))).toMatch(/64 hexadecimal/);
		expect(p.setRoom('')).toBeNull();
		expect(p.room).toBeNull();
		expect(p.setRoom(`  0x${'0f'.repeat(32)}  `)).toBeNull();
		expect(Array.from(p.room ?? [])).toEqual(Array(32).fill(0x0f));
	});

	it('takes a card file, refuses what is not a card or is for another chain, and counts one person once', () => {
		const { p } = setup();
		const a = card('qorechain-diana', 'Alice');
		expect(p.addCard(a.bytes)).toBeNull();
		expect(p.addCard(a.bytes)).toBeNull();
		expect(p.cards.map((c) => [c.account, c.displayName])).toEqual([[a.address, 'Alice']]);
		expect(p.addCard(new Uint8Array([1, 2, 3]))).toBe('This is not a Liro recipient card.');
		expect(p.addCard(card('qorechain-vladi').bytes)).toMatch(
			/qorechain-vladi, not qorechain-diana/
		);
		expect(p.cards.length).toBe(1);
		p.removeCard(a.address);
		expect(p.cards.length).toBe(0);
	});

	it('does not keep the bytes of the caller: a later change to them does not change the card', () => {
		const { p } = setup();
		const a = card();
		const copy = a.bytes.slice();
		p.addCard(copy);
		copy.fill(0);
		expect(Array.from(p.cards[0]?.bytes ?? [])).toEqual(Array.from(a.bytes));
	});
});
