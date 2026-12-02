// The page's half of the localhost bridge's cryptography (SPEC-BRIDGE §4). It produces the same bytes as the signer's
// `src/bridge/crypto.ts`; test/bridge-conformance.test.ts compares the two function by function and against the signer's
// known-answer vectors. Every composite input is a length-framed writer, so no field can slide into its neighbour.
import { v2 } from '@liro/envelope';

const te = new TextEncoder();
export const writer = (): v2.W => new v2.W();

type BridgeName =
	| 'BRIDGE_PAIR_KEY'
	| 'BRIDGE_PAIR_KEY_LINK'
	| 'BRIDGE_PROOF_PAGE'
	| 'BRIDGE_PROOF_BRIDGE'
	| 'BRIDGE_SESSION'
	| 'BRIDGE_REQ'
	| 'BRIDGE_RESP'
	| 'BRIDGE_ENC';

/** KMAC256 (SP 800-185), 256 bits, with the registered customisation string `liro/bridge/2/<name>`. */
export const kmac = (name: BridgeName, key: Uint8Array, message: Uint8Array): Uint8Array =>
	v2.kmac(name, key, message, 32);

/** `H(x)`: the envelope's SHAKE256 framing under the domain `liro/bridge/2/hash`, 32 bytes. */
export const hash = (x: Uint8Array): Uint8Array => v2.hashPure('BRIDGE_HASH', x);

export const equalCt = v2.equalCt;

export function b64u(b: Uint8Array): string {
	let s = '';
	for (const x of b) s += String.fromCharCode(x);
	return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function unb64u(s: unknown, len?: number): Uint8Array {
	if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s))
		throw new Error('a byte field is not base64url');
	const padded = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
	const bin = atob(padded);
	const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
	if (len !== undefined && out.length !== len) throw new Error('a byte field has the wrong length');
	return out;
}

export interface RequestFacts {
	method: string;
	path: string;
	seq: bigint;
	body: Uint8Array;
	origin: string;
}

/** `X-Liro-Mac`: KMAC256(sessionKey, Writer{ str(method), str(path), u64(seq), fixed(32)(H(body)), str(origin) }). */
export function requestMac(sessionKey: Uint8Array, r: RequestFacts): Uint8Array {
	return kmac(
		'BRIDGE_REQ',
		sessionKey,
		writer()
			.str(r.method)
			.str(r.path)
			.u64(r.seq)
			.fixed(hash(r.body), 32, 'H(body)')
			.str(r.origin)
			.done()
	);
}

/** `X-Liro-Rmac`: KMAC256(sessionKey, Writer{ fixed(32)(reqMac), u16(status), fixed(32)(H(body)) }). */
export function responseMac(
	sessionKey: Uint8Array,
	reqMac: Uint8Array,
	status: number,
	body: Uint8Array
): Uint8Array {
	return kmac(
		'BRIDGE_RESP',
		sessionKey,
		writer().fixed(reqMac, 32, 'reqMac').u16(status).fixed(hash(body), 32, 'H(body)').done()
	);
}

// ---- sealed secret fields (§4.2): no endpoint uses them yet; here so the first one that does has a tested mirror

export type Direction = 'c2s' | 's2c';
/** The key of one message in one direction: KMAC256(sessionKey, Writer{ str(dir), u64(seq) }, "enc"). */
const messageKey = (sessionKey: Uint8Array, dir: Direction, seq: bigint) =>
	kmac('BRIDGE_ENC', sessionKey, writer().str(dir).u64(seq).done());

export const aadRequest = (path: string, seq: bigint, sessionId: string): Uint8Array =>
	writer().str(path).u64(seq).str(sessionId).done();
export const aadResponse = (path: string, seq: bigint, reqMac: Uint8Array): Uint8Array =>
	writer().str(path).u64(seq).fixed(reqMac, 32, 'reqMac').done();

const aesKey = (raw: Uint8Array, usage: 'encrypt' | 'decrypt') =>
	crypto.subtle.importKey('raw', raw as BufferSource, 'AES-GCM', false, [usage]);

/**
 * AES-256-GCM under a key of its own for this direction and sequence number, with a RANDOM 96-bit nonce sent in front:
 * nonce ‖ ciphertext ‖ 16-byte tag, base64url. A message can carry any number of sealed fields without ever repeating a
 * (key, nonce) pair.
 */
export async function sealField(
	sessionKey: Uint8Array,
	dir: Direction,
	seq: bigint,
	aad: Uint8Array,
	plaintext: Uint8Array
): Promise<string> {
	const raw = messageKey(sessionKey, dir, seq);
	const nonce = crypto.getRandomValues(new Uint8Array(12));
	try {
		const ct = new Uint8Array(
			await crypto.subtle.encrypt(
				{
					name: 'AES-GCM',
					iv: nonce as BufferSource,
					additionalData: aad as BufferSource,
					tagLength: 128
				},
				await aesKey(raw, 'encrypt'),
				plaintext as BufferSource
			)
		);
		const out = new Uint8Array(12 + ct.length);
		out.set(nonce);
		out.set(ct, 12);
		return b64u(out);
	} finally {
		raw.fill(0);
	}
}

export async function openField(
	sessionKey: Uint8Array,
	dir: Direction,
	seq: bigint,
	aad: Uint8Array,
	sealed: unknown
): Promise<Uint8Array> {
	const bytes = unb64u(sealed);
	if (bytes.length < 12 + 16) throw new Error('a sealed field is too short');
	const raw = messageKey(sessionKey, dir, seq);
	try {
		return new Uint8Array(
			await crypto.subtle.decrypt(
				{
					name: 'AES-GCM',
					iv: bytes.slice(0, 12) as BufferSource,
					additionalData: aad as BufferSource,
					tagLength: 128
				},
				await aesKey(raw, 'decrypt'),
				bytes.slice(12) as BufferSource
			)
		);
	} catch {
		throw new Error('a sealed field does not open');
	} finally {
		raw.fill(0);
	}
}
