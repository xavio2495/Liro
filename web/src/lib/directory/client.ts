// Finding the card of someone you want to send to, and judging it BEFORE asking the signer to use it, so the page can say
// "this person's key changed" in plain words. The card directory is untrusted: it can withhold a card but cannot make one
// that passes, because the card is signed by the person's account key and checked against the chain's key registry here, and
// again by the signer. (SPEC-SERVICES §3.2: GET /v1/directory/:addr.)
import { v2 } from '@liro/envelope';
import { policyFetch } from '@liro/envelope';
import { b64u, unb64u } from '../bridge/crypto.ts';

export interface DirectoryEntry {
	cardV2: Uint8Array;
	deviceList?: Uint8Array;
	rotationCerts?: Uint8Array[];
	updatedAt?: number;
}

/** `GET /v1/directory/:addr`: null when the person has no published card (the relay answers 404, as for an unknown account). */
export async function fetchCard(
	base: string,
	address: string,
	f: typeof fetch = policyFetch()
): Promise<DirectoryEntry | null> {
	const res = await f(`${base.replace(/\/+$/, '')}/v1/directory/${encodeURIComponent(address)}`, {
		cache: 'no-store',
		credentials: 'omit',
		referrerPolicy: 'no-referrer',
		redirect: 'error'
	});
	if (res.status === 404) return null;
	if (!res.ok) throw new Error(`the directory answered ${res.status}`);
	const j = (await res.json()) as {
		cardV2?: string;
		deviceList?: string;
		rotationCerts?: string[];
		updatedAt?: number;
	};
	if (typeof j.cardV2 !== 'string') throw new Error('the directory answer has no card');
	return {
		cardV2: unb64u(j.cardV2),
		...(j.deviceList ? { deviceList: unb64u(j.deviceList) } : {}),
		...(j.rotationCerts ? { rotationCerts: j.rotationCerts.map((c) => unb64u(c)) } : {}),
		...(j.updatedAt !== undefined ? { updatedAt: j.updatedAt } : {})
	};
}

/** A card pasted or scanned as text: base64url of the card's bytes, whitespace ignored. Null if it is not a card at all. */
export function parseCardText(text: string): Uint8Array | null {
	const t = text.replace(/\s+/g, '');
	try {
		const bytes = unb64u(t);
		v2.decodeCardV2(bytes);
		return bytes;
	} catch {
		return null;
	}
}
export const cardToText = (card: Uint8Array): string => b64u(card);

/** What the chain says about one account right now. Any part may be unknown (null). */
export interface AccountFacts {
	/** The account's registered ML-DSA key. */
	accountKey: Uint8Array | null;
	/** The registered ML-KEM key and the height it was registered at. */
	kem: { publicKey: Uint8Array; registeredHeight: bigint } | null;
	/** The account's card watermark (cards issued before it are revoked). */
	watermark: bigint | null;
}

export type CardVerdict =
	| { ok: true; card: v2.CardV2; bytes: Uint8Array; name: string; notes: string[] }
	| {
			ok: false;
			/** What to do about it: ask for a card, ask for a fresh one, or give up on this person. */
			kind:
				'no-card' | 'wrong-person' | 'changed' | 'expired' | 'revoked' | 'unchecked' | 'invalid';
			message: string;
	  };

export const cardMessages = {
	noCard: "This person hasn't published a Liro card yet. Ask them for theirs.",
	wrongPerson: 'This card does not belong to the person you chose. Ask them for their own card.',
	changed: "This person's keys have changed since their card was made. Ask them for a fresh card.",
	expired: 'This card has run out. Ask them for a fresh one.',
	revoked: 'This card was withdrawn by its owner. Ask them for a fresh one.',
	unchecked: "We couldn't check this person's keys on QoreChain right now. Try again in a moment.",
	invalid: "That isn't a Liro card, or it is damaged. Ask them to send it again."
} as const;

/**
 * Judges a recipient's card at this moment: it must be a valid v2 card for the person asked about, on this chain, signed by
 * their registered key, naming the encryption key the chain has registered, not out of date and not withdrawn. The signer
 * does the same again before it uses the card.
 */
export function judgeRecipient(
	bytes: Uint8Array | null,
	o: {
		address: string;
		chainId: string;
		evmChainId: number;
		facts: AccountFacts | null;
		now: bigint;
	}
): CardVerdict {
	if (!bytes) return { ok: false, kind: 'no-card', message: cardMessages.noCard };
	let card: v2.CardV2;
	try {
		card = v2.decodeCardV2(bytes);
	} catch {
		return { ok: false, kind: 'invalid', message: cardMessages.invalid };
	}
	if (card.account !== o.address || card.chainId !== o.chainId || card.evmChainId !== o.evmChainId)
		return { ok: false, kind: 'wrong-person', message: cardMessages.wrongPerson };
	if (o.now > card.expiresAt) return { ok: false, kind: 'expired', message: cardMessages.expired };
	const f = o.facts;
	if (!f?.accountKey || !f.kem)
		return { ok: false, kind: 'unchecked', message: cardMessages.unchecked };
	const j = v2.judgeCardV2(card, {
		accountKeys: [f.accountKey],
		kem: f.kem,
		anchoredAt: o.now,
		watermark: f.watermark
	});
	if (j.ok) return { ok: true, card, bytes, name: card.displayName, notes: j.notes };
	if (j.unverifiable) return { ok: false, kind: 'changed', message: cardMessages.changed };
	if (/withdrawn|revoked|watermark/i.test(j.reason))
		return { ok: false, kind: 'revoked', message: cardMessages.revoked };
	if (/expired/i.test(j.reason))
		return { ok: false, kind: 'expired', message: cardMessages.expired };
	if (/registered on chain|registration/i.test(j.reason))
		return { ok: false, kind: 'changed', message: cardMessages.changed };
	return { ok: false, kind: 'wrong-person', message: cardMessages.wrongPerson };
}
