// The pairing transcript (SPEC-BRIDGE §4.1), mirrored from the signer's `src/bridge/transcript.ts`. Pure functions.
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
