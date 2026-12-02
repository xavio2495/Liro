import { createHash } from 'node:crypto';
import { v2 } from '@liro/envelope';
import { mldsa87 } from '@qorechain/pqc';
import { generateSealKeys, recipientCardText } from '@qorechain/qoreseal';
import { addressFromBytes } from '@qorechain/qoresign';
import { describe, expect, it } from 'vitest';
import { b64u } from '../src/lib/bridge/crypto.ts';
import {
	cardMessages,
	cardToText,
	fetchCard,
	judgeRecipient,
	parseCardText
} from '../src/lib/directory/client.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const NOW = 1_800_000_000n;
const CHAIN = { chainId: 'qorechain-diana', evmChainId: 9800 };

function person(
	over: {
		issued?: bigint;
		expires?: bigint;
		height?: bigint;
		account?: string;
		signWith?: Uint8Array;
	} = {}
) {
	const kp = mldsa87.keygen();
	const keys = generateSealKeys();
	const address = addressFromBytes(rnd(20)).bech32;
	const kemKeyId = new Uint8Array(createHash('sha3-256').update(keys.mlkemPublicKey).digest());
	const text = recipientCardText({
		chainId: CHAIN.chainId,
		address: over.account ?? address,
		mlkemKeySha3: hex(kemKeyId),
		x25519PublicKey: hex(keys.x25519PublicKey as Uint8Array),
		issuedAt: '2026-12-01T00:00:00Z'
	});
	const bytes = v2.encodeCardV2(
		v2.signCardV2(over.signWith ?? kp.secretKey, {
			account: over.account ?? address,
			...CHAIN,
			cardText: text,
			kemKeyId,
			kemRegisteredHeight: over.height ?? 100n,
			issuedAt: over.issued ?? NOW - 1000n,
			expiresAt: over.expires ?? NOW + 86_400n,
			seq: 1n,
			displayName: 'Alice'
		})
	);
	const facts = {
		accountKey: kp.publicKey,
		kem: { publicKey: keys.mlkemPublicKey, registeredHeight: 100n },
		watermark: 0n
	};
	return { address, bytes, facts, kp, keys };
}
const judge = (
	p: ReturnType<typeof person>,
	over: Partial<Parameters<typeof judgeRecipient>[1]> = {},
	bytes: Uint8Array | null = p.bytes
) => judgeRecipient(bytes, { address: p.address, ...CHAIN, facts: p.facts, now: NOW, ...over });

describe('judging a recipient’s card before asking the signer to use it', () => {
	it('accepts a current card of the right person and shows their chosen name', () => {
		const p = person();
		const v = judge(p);
		expect(v).toMatchObject({ ok: true, name: 'Alice' });
	});

	it('says plainly what is wrong, and what to do about it', () => {
		const p = person();
		expect(judge(p, {}, null)).toMatchObject({
			ok: false,
			kind: 'no-card',
			message: cardMessages.noCard
		});
		expect(judge(p, {}, rnd(200))).toMatchObject({ ok: false, kind: 'invalid' });
		expect(judge(p, { address: addressFromBytes(rnd(20)).bech32 })).toMatchObject({
			ok: false,
			kind: 'wrong-person'
		});
		expect(judge(p, { chainId: 'qorechain-vladi' })).toMatchObject({
			ok: false,
			kind: 'wrong-person'
		});
		expect(judge(person({ expires: NOW - 1n, issued: NOW - 1000n }))).toMatchObject({
			ok: false,
			kind: 'expired'
		});
		expect(judge(p, { facts: null })).toMatchObject({ ok: false, kind: 'unchecked' });
		expect(judge(p, { facts: { ...p.facts, kem: null } })).toMatchObject({
			ok: false,
			kind: 'unchecked'
		});
	});

	it('a person whose encryption key was replaced since the card was made is "changed", not a forgery', () => {
		const p = person({ height: 100n });
		const newer = {
			...p.facts,
			kem: { publicKey: generateSealKeys().mlkemPublicKey, registeredHeight: 900n }
		};
		expect(judge(p, { facts: newer })).toMatchObject({
			ok: false,
			kind: 'changed',
			message: cardMessages.changed
		});
		// a card that names a different key at the very height the chain registered is not that person's card either
		const sameHeightOtherKey = {
			...p.facts,
			kem: { publicKey: generateSealKeys().mlkemPublicKey, registeredHeight: 100n }
		};
		expect(judge(p, { facts: sameHeightOtherKey }).ok).toBe(false);
	});

	it('a card signed by another key than the registered one, and a withdrawn card, are refused', () => {
		const p = person();
		expect(
			judge(p, { facts: { ...p.facts, accountKey: mldsa87.keygen().publicKey } })
		).toMatchObject({ ok: false, kind: 'changed' });
		const revoked = judge(p, { facts: { ...p.facts, watermark: NOW } });
		expect(revoked).toMatchObject({ ok: false, kind: 'revoked' });
	});

	it('a card issued after now (a clock far ahead) is refused', () => {
		const p = person({ issued: NOW + 10_000n, expires: NOW + 20_000n });
		expect(judge(p).ok).toBe(false);
	});
});

describe('the card directory and pasted cards', () => {
	it('fetches an entry, and a 404 is "no card", not an error', async () => {
		const p = person();
		const f = (async (url: string) => {
			expect(url).toBe(`https://relay.example/v1/directory/${p.address}`);
			return new Response(JSON.stringify({ cardV2: b64u(p.bytes), updatedAt: 5 }), { status: 200 });
		}) as unknown as typeof fetch;
		const e = await fetchCard('https://relay.example/', p.address, f);
		expect(Array.from(e?.cardV2 ?? [])).toEqual(Array.from(p.bytes));
		expect(e?.updatedAt).toBe(5);
		expect(
			await fetchCard(
				'https://relay.example',
				p.address,
				(async () => new Response('', { status: 404 })) as never
			)
		).toBeNull();
		await expect(
			fetchCard(
				'https://relay.example',
				p.address,
				(async () => new Response('', { status: 500 })) as never
			)
		).rejects.toThrow();
		await expect(
			fetchCard(
				'https://relay.example',
				p.address,
				(async () => new Response('{}', { status: 200 })) as never
			)
		).rejects.toThrow();
	});

	it('a directory that returns someone else’s card is caught by the judging, not trusted', async () => {
		const asked = person();
		const other = person();
		const entry = { cardV2: other.bytes };
		expect(
			judgeRecipient(entry.cardV2, {
				address: asked.address,
				...CHAIN,
				facts: other.facts,
				now: NOW
			})
		).toMatchObject({ ok: false, kind: 'wrong-person' });
	});

	it('pasted card text round trips, tolerates whitespace and line breaks, and refuses anything else', () => {
		const p = person();
		const text = cardToText(p.bytes);
		expect(Array.from(parseCardText(`  ${text.slice(0, 40)}\n${text.slice(40)}  `) ?? [])).toEqual(
			Array.from(p.bytes)
		);
		expect(parseCardText('not a card')).toBeNull();
		expect(parseCardText('')).toBeNull();
		expect(parseCardText(b64u(rnd(300)))).toBeNull();
	});
});
