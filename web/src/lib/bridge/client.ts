// The page's side of the localhost bridge (SPEC-BRIDGE §4). The page proves nothing secret before the bridge has proved,
// with the typed pairing code, that it is the bridge the person is looking at; every later request carries a MAC that
// covers its method, path, sequence number, body and origin, and every answer must carry a valid MAC of its own or the page
// refuses it. There is no unauthenticated mode. Mirrors the signer's reference page client (src/bridge/page-client.ts).
import { mlkemEncapsulate } from '@qorechain/qoreseal';
import { b64u, equalCt, requestMac, responseMac, unb64u } from './crypto.ts';
import {
	bridgeProof,
	normaliseCode,
	type PairReply,
	pageProof,
	pairKey,
	sessionKeyOf
} from './transcript.ts';

/** Said when the browser could not reach the signer: not running, or the browser's permission was refused. */
export const bridgeUnreachable =
	'The browser could not reach the signer on this computer. Check that it is running. If your browser asked to allow access to devices on your network, allow it, then try again.';

export class NotYourBridge extends Error {
	constructor(message = "the bridge's proof did not verify: this is not your bridge") {
		super(message);
		this.name = 'NotYourBridge';
	}
}
export class BridgeError extends Error {
	constructor(
		readonly code: string,
		message: string,
		readonly status: number
	) {
		super(message);
		this.name = 'BridgeError';
	}
}

export interface PageStart {
	np: Uint8Array;
	body: { Np: string };
}
export function pageBegin(np: Uint8Array = crypto.getRandomValues(new Uint8Array(32))): PageStart {
	return { np, body: { Np: b64u(np) } };
}

export interface BridgeStartReply {
	pairingId: string;
	Nb: string;
	pk: string;
	bridgeId: string;
}
export interface PairFinishReply {
	sessionId: string;
	expiresAt: string;
	network: string;
	address: string;
	bridgeId: string;
	proofB: string;
}
export interface PageFinish {
	body: { pairingId: string; ct: string; proofP: string };
	/** Verifies the bridge's reply; throws `NotYourBridge` unless every field is covered by a valid proofB. */
	verify(reply: PairFinishReply): { sessionKey: Uint8Array; reply: PairReply };
}

/**
 * Builds the second pairing message from the bridge's first answer and the typed code. A malformed code throws `BadCode`
 * here, before anything is sent. `m` is for the known-answer tests only (the real page uses a random one).
 */
export function pageFinish(
	origin: string,
	start: PageStart,
	reply: BridgeStartReply,
	typedCode: string,
	m?: Uint8Array
): PageFinish {
	const nb = unb64u(reply.Nb, 32);
	const pk = unb64u(reply.pk, 1568);
	const k0 = pairKey(typedCode, start.np, nb, pk, origin);
	const { cipherText: ct, sharedSecret: ss } = mlkemEncapsulate(pk, m);
	const proofP = pageProof(k0, ct, start.np, nb);
	return {
		body: { pairingId: reply.pairingId, ct: b64u(ct), proofP: b64u(proofP) },
		verify(r) {
			const sessionKey = sessionKeyOf(k0, ss, ct, start.np, nb);
			let rep: PairReply;
			let given: Uint8Array | undefined;
			try {
				rep = {
					sessionId: r.sessionId,
					expiresAt: BigInt(r.expiresAt),
					network: r.network,
					address: r.address,
					bridgeId: r.bridgeId
				};
				given = unb64u(r.proofB, 32);
			} catch {
				sessionKey.fill(0);
				throw new NotYourBridge();
			}
			const expected = bridgeProof(sessionKey, rep, proofP, start.np, nb);
			if (!equalCt(expected, given) || r.bridgeId !== reply.bridgeId) {
				sessionKey.fill(0);
				throw new NotYourBridge();
			}
			return { sessionKey, reply: rep };
		}
	};
}

export interface BridgeSession {
	address: string;
	network: string;
	bridgeId: string;
	expiresAt: number;
}

const te = new TextEncoder();
const td = new TextDecoder();

export interface BridgeClientOptions {
	/** `http://127.0.0.1:<port>`: the host must be exactly this. */
	base: string;
	/** This page's origin (`location.origin`). */
	origin: string;
	fetch?: typeof fetch;
}

export class BridgeClient {
	private key: Uint8Array | null = null;
	private sessionId = '';
	private seq = 0n;
	private info: BridgeSession | null = null;
	private readonly f: typeof fetch;

	constructor(private readonly o: BridgeClientOptions) {
		if (!/^http:\/\/127\.0\.0\.1:\d{1,5}$/.test(o.base))
			throw new Error('the bridge is reached at http://127.0.0.1:<port> only');
		this.f = o.fetch ?? fetch.bind(globalThis);
	}

	get session(): BridgeSession | null {
		return this.info;
	}

	private async raw(
		method: 'GET' | 'POST',
		path: string,
		body: Uint8Array,
		extra: Record<string, string> = {}
	) {
		let res: Response;
		try {
			res = await this.f(`${this.o.base}${path}`, {
				method,
				headers: {
					'X-Liro-Bridge': '2',
					...(method === 'POST' ? { 'Content-Type': 'application/json' } : {}),
					...extra
				},
				...(method === 'POST' ? { body: body as BodyInit } : {}),
				cache: 'no-store',
				credentials: 'omit',
				referrerPolicy: 'no-referrer',
				redirect: 'error'
			});
		} catch {
			// a refused browser permission ("allow access to devices on your network") and a signer that is not running both
			// arrive as a failed fetch, not a status
			throw new BridgeError('UNREACHABLE', bridgeUnreachable, 0);
		}
		return { res, bytes: new Uint8Array(await res.arrayBuffer()) };
	}

	private static parse(bytes: Uint8Array): {
		ok?: boolean;
		result?: unknown;
		error?: { code?: string; message?: string };
	} {
		try {
			return JSON.parse(td.decode(bytes));
		} catch {
			return {};
		}
	}

	/** Whether a bridge is there, and nothing more: the answer is not authenticated and is not believed for anything else. */
	async status(): Promise<{
		version?: string;
		network?: string;
		locked?: boolean;
		paired?: boolean;
	}> {
		const { res, bytes } = await this.raw('GET', '/v2/status', new Uint8Array(0));
		if (!res.ok) throw new BridgeError('UNREACHABLE', 'the bridge did not answer', res.status);
		return (BridgeClient.parse(bytes).result ?? {}) as never;
	}

	/** Pairs with the code shown in the signer's terminal. Nothing secret is sent before the bridge's proof verifies. */
	async pair(typedCode: string): Promise<BridgeSession> {
		this.end();
		const start = pageBegin();
		// a malformed code fails before the first request: type it wrong and nothing goes out
		normaliseCode(typedCode);
		const a = await this.raw('POST', '/v2/pair/start', te.encode(JSON.stringify(start.body)));
		const first = BridgeClient.parse(a.bytes);
		if (!a.res.ok || !first.result)
			throw new BridgeError(
				first.error?.code ?? 'ERROR',
				first.error?.message ?? 'the bridge refused',
				a.res.status
			);
		const fin = pageFinish(this.o.origin, start, first.result as BridgeStartReply, typedCode);
		const b = await this.raw('POST', '/v2/pair/finish', te.encode(JSON.stringify(fin.body)));
		const second = BridgeClient.parse(b.bytes);
		if (!b.res.ok || !second.result)
			throw new BridgeError(
				second.error?.code ?? 'ERROR',
				second.error?.message ?? 'the bridge refused',
				b.res.status
			);
		const { sessionKey, reply } = fin.verify(second.result as PairFinishReply);
		this.key = sessionKey;
		this.sessionId = reply.sessionId;
		this.seq = 0n;
		this.info = {
			address: reply.address,
			network: reply.network,
			bridgeId: reply.bridgeId,
			expiresAt: Number(reply.expiresAt)
		};
		return this.info;
	}

	/** An authenticated request. The answer is returned only if it carries a valid MAC of this very request. */
	async call<T = unknown>(path: string, payload: unknown = {}): Promise<T> {
		const key = this.key;
		if (!key) throw new BridgeError('NOT_PAIRED', 'pair with the bridge first', 0);
		const body = te.encode(JSON.stringify(payload));
		const seq = ++this.seq;
		const mac = requestMac(key, { method: 'POST', path, seq, body, origin: this.o.origin });
		const { res, bytes } = await this.raw('POST', path, body, {
			'X-Liro-Session': this.sessionId,
			'X-Liro-Seq': seq.toString(),
			'X-Liro-Mac': b64u(mac)
		});
		const given = res.headers.get('x-liro-rmac');
		let ok = false;
		if (given) {
			try {
				ok = equalCt(responseMac(key, mac, res.status, bytes), unb64u(given, 32));
			} catch {
				ok = false;
			}
		}
		// an answer with no valid MAC is not the bridge's, whatever it says (an error included)
		if (!ok) throw new NotYourBridge('the bridge’s answer was not authentic');
		const j = BridgeClient.parse(bytes);
		if (!res.ok)
			throw new BridgeError(
				j.error?.code ?? 'ERROR',
				j.error?.message ?? 'the bridge refused',
				res.status
			);
		return j.result as T;
	}

	/** Ends the session on the bridge (best effort) and wipes the key here. */
	async close(): Promise<void> {
		if (this.key) {
			try {
				await this.call('/v2/session/end', {});
			} catch {
				/* the key is wiped either way */
			}
		}
		this.end();
	}

	/** Wipes the session key without telling the bridge. */
	end(): void {
		this.key?.fill(0);
		this.key = null;
		this.info = null;
		this.sessionId = '';
		this.seq = 0n;
	}
}
