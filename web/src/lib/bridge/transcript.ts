// The pairing transcript (SPEC-BRIDGE §4.1), mirrored from the signer's `src/bridge/transcript.ts`. Pure functions.
import { v2 } from '@liro/envelope';
import { WORDLIST } from '../send/wordlist.ts';
import { equalCt, hash, kmac, writer } from './crypto.ts';

export const CODE_WORDS = 8;
const WORDS: ReadonlySet<string> = new Set(WORDLIST);
const te = new TextEncoder();

export class BadCode extends Error {
	constructor() {
		super(`the pairing code is ${CODE_WORDS} words from the list`);
		this.name = 'BadCode';
	}
}

/** NFKD, lower case, trim, split on whitespace runs; every word must be in the BIP-39 English list; single spaces. */
export function normaliseCode(code: string): string {
	const words = code.normalize('NFKD').toLowerCase().trim().split(/\s+/u);
	if (words.length !== CODE_WORDS || words.some((w) => !WORDS.has(w))) throw new BadCode();
	return words.join(' ');
}

/** K0 = KMAC256(K = utf8(normalise(C)), X = Writer{ fixed(32)(Np), fixed(32)(Nb), fixed(32)(H(pk)), str(origin) }). */
export function pairKey(
	code: string,
	np: Uint8Array,
	nb: Uint8Array,
	pk: Uint8Array,
	origin: string
): Uint8Array {
	const x = writer()
		.fixed(np, 32, 'Np')
		.fixed(nb, 32, 'Nb')
		.fixed(hash(pk), 32, 'H(pk)')
		.str(origin)
		.done();
	return kmac('BRIDGE_PAIR_KEY', te.encode(normaliseCode(code)), x);
}

/** proofP = KMAC256(K0, Writer{ str("page"), bytes(ct), fixed(32)(Np), fixed(32)(Nb) }). */
export function pageProof(
	k0: Uint8Array,
	ct: Uint8Array,
	np: Uint8Array,
	nb: Uint8Array
): Uint8Array {
	return kmac(
		'BRIDGE_PROOF_PAGE',
		k0,
		writer().str('page').bytes(ct).fixed(np, 32, 'Np').fixed(nb, 32, 'Nb').done()
	);
}

/** sessionKey = KMAC256(K0, Writer{ bytes(ss), bytes(ct), fixed(32)(Np), fixed(32)(Nb) }). */
export function sessionKeyOf(
	k0: Uint8Array,
	ss: Uint8Array,
	ct: Uint8Array,
	np: Uint8Array,
	nb: Uint8Array
): Uint8Array {
	return kmac(
		'BRIDGE_SESSION',
		k0,
		writer().bytes(ss).bytes(ct).fixed(np, 32, 'Np').fixed(nb, 32, 'Nb').done()
	);
}

export interface PairReply {
	sessionId: string;
	expiresAt: bigint;
	network: string;
	address: string;
	bridgeId: string;
}

/** The canonical reply: Writer{ str(sessionId), u64(expiresAt), str(network), str(address), str(bridgeId) }. */
export const replyBytes = (r: PairReply): Uint8Array =>
	writer().str(r.sessionId).u64(r.expiresAt).str(r.network).str(r.address).str(r.bridgeId).done();

/** proofB = KMAC256(sessionKey, Writer{ str("bridge"), fixed(32)(H(reply)), fixed(32)(proofP), fixed(32)(Np), fixed(32)(Nb) }). */
export function bridgeProof(
	sessionKey: Uint8Array,
	reply: PairReply,
	proofP: Uint8Array,
	np: Uint8Array,
	nb: Uint8Array
): Uint8Array {
	return kmac(
		'BRIDGE_PROOF_BRIDGE',
		sessionKey,
		writer()
			.str('bridge')
			.fixed(hash(replyBytes(reply)), 32, 'H(reply)')
			.fixed(proofP, 32, 'proofP')
			.fixed(np, 32, 'Np')
			.fixed(nb, 32, 'Nb')
			.done()
	);
}

export { equalCt };

/** The secret in a one-click pairing link (SPEC-BRIDGE §4.4): 128 random bits, carried in the link's fragment. */
export const LINK_SECRET_BYTES = 16;

/** K0 for a link pairing: the same input as `pairKey`, the 16-byte link secret as the key, and its OWN customisation string. */
export function pairKeyLink(
	secret: Uint8Array,
	np: Uint8Array,
	nb: Uint8Array,
	pk: Uint8Array,
	origin: string
): Uint8Array {
	if (secret.length !== LINK_SECRET_BYTES)
		throw new BadLink('the link secret is not the right size');
	const x = writer()
		.fixed(np, 32, 'Np')
		.fixed(nb, 32, 'Nb')
		.fixed(hash(pk), 32, 'H(pk)')
		.str(origin)
		.done();
	return kmac('BRIDGE_PAIR_KEY_LINK', secret, x);
}

export class BadLink extends Error {
	constructor(message = 'this pairing link is not valid') {
		super(message);
		this.name = 'BadLink';
	}
}

/**
 * Four decimal digits both ends can show, from K0 (known only to a side that holds the secret). They are not an authenticator:
 * they are what the PERSON types from their own terminal, which a listener that is not the person's signer cannot show.
 */
export function confirmDigits(
	k0: Uint8Array,
	ct: Uint8Array,
	np: Uint8Array,
	nb: Uint8Array
): string {
	const m = writer().str('confirm').bytes(ct).fixed(np, 32, 'Np').fixed(nb, 32, 'Nb').done();
	const d = v2.kmac('BRIDGE_CONFIRM', k0, m, 4);
	const n =
		((d[0] ?? 0) * 2 ** 24 + (d[1] ?? 0) * 2 ** 16 + (d[2] ?? 0) * 2 ** 8 + (d[3] ?? 0)) % 10_000;
	return String(n).padStart(4, '0');
}

/** Whether what the person typed is the four digits the terminal shows. Constant time. */
export function confirmationMatches(typed: string, expected: string): boolean {
	const a = te.encode(typed.trim());
	const b = te.encode(expected);
	return /^[0-9]{4}$/.test(expected) && equalCt(a, b);
}

/**
 * `#liro-pair=<base64url secret>&port=<n>` from a page address. The caller removes the fragment from the address bar at once
 * and keeps the secret in memory only. Anything malformed is refused.
 */
export function parsePairFragment(hash: string): { secret: Uint8Array; port?: number } {
	const params = new URLSearchParams(hash.replace(/^#/, ''));
	const raw = params.get('liro-pair');
	if (!raw) throw new BadLink('this link has no pairing secret');
	if (!/^[A-Za-z0-9_-]+$/.test(raw)) throw new BadLink();
	let secret: Uint8Array;
	try {
		secret = Uint8Array.from(
			atob(
				raw
					.replace(/-/g, '+')
					.replace(/_/g, '/')
					.padEnd(Math.ceil(raw.length / 4) * 4, '=')
			),
			(c) => c.charCodeAt(0)
		);
	} catch {
		throw new BadLink();
	}
	if (secret.length !== LINK_SECRET_BYTES) throw new BadLink();
	const p = params.get('port');
	if (p === null) return { secret };
	// plain decimal digits only: Number() would also read 0x1000, 1e4 and +41763 as ports
	const port = /^[1-9][0-9]{3,4}$/.test(p) ? Number(p) : 0;
	if (port < 1024 || port > 65535) throw new BadLink("the link's port is not a port");
	return { secret, port };
}
