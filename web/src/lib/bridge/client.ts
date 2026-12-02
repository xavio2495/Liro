// The page's side of the localhost bridge (SPEC-BRIDGE §4). The page proves nothing secret before the bridge has proved,
// with the typed pairing code, that it is the bridge the person is looking at; every later request carries a MAC that
// covers its method, path, sequence number, body and origin, and every answer must carry a valid MAC of its own or the page
// refuses it. There is no unauthenticated mode. Mirrors the signer's reference page client (src/bridge/page-client.ts).
import { v2 } from '@liro/envelope';
import { mlkemEncapsulate } from '@qorechain/qoreseal';
import {
	aadResponse,
	b64u,
	equalCt,
	openField,
	requestMac,
	responseMac,
	unb64u
} from './crypto.ts';
import {
	bridgeProof,
	confirmDigits,
	normaliseCode,
	type PairReply,
	pageProof,
	pairKey,
	pairKeyLink,
	sessionKeyOf
} from './transcript.ts';

/** Said when the browser could not reach the signer: not running, or the browser's permission was refused. */
export const bridgeUnreachable =
	'The browser could not reach the signer on this computer. Check that it is running. If your browser asked to allow access to devices on your network, allow it, then try again.';

export class NotYourBridge extends Error {
	/** A sentence for the person: what the signer's proof or answer got wrong. */
	get userMessage(): string {
		return `${this.message}. Do not continue.`;
	}
	constructor(message = "the bridge's proof did not verify: this is not your bridge") {
		super(message);
		this.name = 'NotYourBridge';
	}
}
export class BridgeError extends Error {
	/** The signer's own sentence (authenticated), shown as it is. */
	get userMessage(): string {
		return this.message;
	}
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
	body: { Np: string; mode?: 'link' };
}
/** The first pairing message of a one-click link pairing: the same, marked as a link pairing. */
export function pageBeginLink(
	np: Uint8Array = crypto.getRandomValues(new Uint8Array(32))
): PageStart {
	return { np, body: { Np: b64u(np), mode: 'link' } };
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
	return finishWith(
		origin,
		start,
		reply,
		(nb, pk) => pairKey(typedCode, start.np, nb, pk, origin),
		m
	);
}

/**
 * The link variant: the 16-byte secret from the link replaces the typed words. Also returns the four digits THIS side computed;
 * the terminal shows the same four, and the page must not use the session until the PERSON has typed what the terminal showed
 * (SPEC-BRIDGE §4.4, LINK-1): they are not displayed by the page.
 */
export function pageFinishLink(
	origin: string,
	start: PageStart,
	reply: BridgeStartReply,
	secret: Uint8Array,
	m?: Uint8Array
): PageFinish & { confirmation: string } {
	return finishWith(
		origin,
		start,
		reply,
		(nb, pk) => pairKeyLink(secret, start.np, nb, pk, origin),
		m,
		true
	) as PageFinish & { confirmation: string };
}

function finishWith(
	origin: string,
	start: PageStart,
	reply: BridgeStartReply,
	makeK0: (nb: Uint8Array, pk: Uint8Array) => Uint8Array,
	m?: Uint8Array,
	withConfirmation = false
): PageFinish & { confirmation?: string } {
	const nb = unb64u(reply.Nb, 32);
	const pk = unb64u(reply.pk, 1568);
	const k0 = makeK0(nb, pk); // throws on a malformed code or link: nothing is sent
	const { cipherText: ct, sharedSecret: ss } = mlkemEncapsulate(pk, m);
	const proofP = pageProof(k0, ct, start.np, nb);
	return {
		...(withConfirmation ? { confirmation: confirmDigits(k0, ct, start.np, nb) } : {}),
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
/** An ordinary request is answered at once; one that waits for a person at the signer's terminal can take two minutes. */
const SHORT_MS = 15_000;
export const CONFIRM_MS = 130_000;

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
		extra: Record<string, string> = {},
		timeoutMs = SHORT_MS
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
				redirect: 'error',
				signal: AbortSignal.timeout(timeoutMs)
			});
		} catch (e) {
			if (e instanceof DOMException && (e.name === 'TimeoutError' || e.name === 'AbortError'))
				throw new BridgeError('TIMEOUT', 'the signer did not answer in time', 0);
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

	/**
	 * The first half of pairing: asks the signer to pair. The person answers "show a code?" at its terminal, reads the words, and
	 * the page then asks for them: `finish(words)` is the second half. Each half can wait for the person (up to the terminal's own
	 * timeout), so each has the long wait.
	 */
	async pairStart(): Promise<{ finish(typedCode: string): Promise<BridgeSession> }> {
		this.end();
		const start = pageBegin();
		const a = await this.raw(
			'POST',
			'/v2/pair/start',
			te.encode(JSON.stringify(start.body)),
			{},
			CONFIRM_MS
		);
		const first = BridgeClient.parse(a.bytes);
		if (!a.res.ok || !first.result)
			throw new BridgeError(
				first.error?.code ?? 'ERROR',
				first.error?.message ?? 'the bridge refused',
				a.res.status
			);
		return {
			finish: async (typedCode: string): Promise<BridgeSession> => {
				// a malformed code fails before the second request: type it wrong and nothing more goes out
				normaliseCode(typedCode);
				const fin = pageFinish(this.o.origin, start, first.result as BridgeStartReply, typedCode);
				const b = await this.raw(
					'POST',
					'/v2/pair/finish',
					te.encode(JSON.stringify(fin.body)),
					{},
					CONFIRM_MS
				);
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
		};
	}

	/**
	 * A one-click link pairing (SPEC-BRIDGE §4.4). The signer's terminal asks the person to accept and shows four digits. The
	 * session is NOT usable when `finish` returns: it holds the digits this side computed, and `activate()` makes the session
	 * usable only when the caller has checked that the PERSON typed the same four (LINK-1: a listener the person was tricked into
	 * pairing with has the link's secret but cannot put the right digits on the person's own terminal).
	 */
	async pairStartLink(secret: Uint8Array): Promise<{
		finish(): Promise<{ confirmation: string; activate(): BridgeSession; discard(): void }>;
	}> {
		this.end();
		const start = pageBeginLink();
		const a = await this.raw(
			'POST',
			'/v2/pair/start',
			te.encode(JSON.stringify(start.body)),
			{},
			CONFIRM_MS
		);
		const first = BridgeClient.parse(a.bytes);
		if (!a.res.ok || !first.result)
			throw new BridgeError(
				first.error?.code ?? 'ERROR',
				first.error?.message ?? 'the bridge refused',
				a.res.status
			);
		return {
			finish: async () => {
				const fin = pageFinishLink(this.o.origin, start, first.result as BridgeStartReply, secret);
				const b = await this.raw(
					'POST',
					'/v2/pair/finish',
					te.encode(JSON.stringify(fin.body)),
					{},
					CONFIRM_MS
				);
				const second = BridgeClient.parse(b.bytes);
				if (!b.res.ok || !second.result)
					throw new BridgeError(
						second.error?.code ?? 'ERROR',
						second.error?.message ?? 'the bridge refused',
						b.res.status
					);
				const { sessionKey, reply } = fin.verify(second.result as PairFinishReply);
				return {
					confirmation: fin.confirmation,
					activate: () => {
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
					},
					discard: () => sessionKey.fill(0)
				};
			}
		};
	}

	/** Pairs when the code is already known (a test, or a signer that shows it first). Nothing secret is sent before the bridge's proof verifies. */
	async pair(typedCode: string): Promise<BridgeSession> {
		// a malformed code fails before the first request: type it wrong and nothing goes out
		normaliseCode(typedCode);
		return (await this.pairStart()).finish(typedCode);
	}

	private tail: Promise<unknown> = Promise.resolve();

	/**
	 * An authenticated request. The answer is returned only if it carries a valid MAC of this very request. Requests of a
	 * session go out strictly one after another: the bridge refuses a sequence number that is not above the last it saw, so
	 * the next number is taken only when the previous request has been answered.
	 */
	call<T = unknown>(
		path: string,
		payload: unknown = {},
		o: { timeoutMs?: number } = {}
	): Promise<T> {
		return this.callRaw<T>(path, payload, o).then((r) => r.result);
	}

	/** `call`, also returning what is needed to open a sealed field of the answer: its sequence number and request MAC. */
	callRaw<T = unknown>(
		path: string,
		payload: unknown = {},
		o: { timeoutMs?: number } = {}
	): Promise<{ result: T; seq: bigint; reqMac: Uint8Array; path: string }> {
		const run = () => this.send<T>(path, payload, o.timeoutMs ?? SHORT_MS);
		const p = this.tail.then(run, run);
		this.tail = p.catch(() => undefined);
		return p;
	}

	private async send<T>(
		path: string,
		payload: unknown,
		timeoutMs: number
	): Promise<{ result: T; seq: bigint; reqMac: Uint8Array; path: string }> {
		const key = this.key;
		if (!key) throw new BridgeError('NOT_PAIRED', 'pair with the bridge first', 0);
		const body = te.encode(JSON.stringify(payload));
		const seq = ++this.seq;
		const mac = requestMac(key, { method: 'POST', path, seq, body, origin: this.o.origin });
		const { res, bytes } = await this.raw(
			'POST',
			path,
			body,
			{
				'X-Liro-Session': this.sessionId,
				'X-Liro-Seq': seq.toString(),
				'X-Liro-Mac': b64u(mac)
			},
			timeoutMs
		);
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
		return { result: j.result as T, seq, reqMac: mac, path };
	}

	/** Opens a sealed field of an answer (key per direction and sequence number, bound to the path and the request MAC). */
	async openSealed(
		sealed: unknown,
		a: { path: string; seq: bigint; reqMac: Uint8Array }
	): Promise<unknown> {
		const key = this.key;
		if (!key) throw new BridgeError('NOT_PAIRED', 'pair with the bridge first', 0);
		try {
			const plain = await openField(
				key,
				's2c',
				a.seq,
				aadResponse(a.path, a.seq, a.reqMac),
				sealed
			);
			return JSON.parse(td.decode(plain));
		} catch {
			throw new NotYourBridge('a sealed answer did not open');
		}
	}

	// ---- device cards (SPEC-BRIDGE §6.7): each waits for a yes at the signer's terminal ----------------------------------

	/**
	 * Asks the signer to certify a device. The card's sequence number is chosen by the signer. The page does not take the
	 * returned card on trust: it must be a canonical card for this account, this device and these keys and capabilities, and
	 * its hash must be the one reported. (The signature itself is checked against the account's registered key by whoever
	 * relies on the card, as a verifier does.)
	 */
	async certifyDevice(
		d: {
			deviceId: Uint8Array;
			sigAlg: 1 | 2;
			mlsSigKey: Uint8Array;
			receiptKey: Uint8Array;
			manifestKey?: Uint8Array;
			capabilities: Array<'chat' | 'receipts' | 'sign-manifest'>;
			expiresAt?: bigint;
			displayName?: string;
		},
		o: { onWaiting?: () => void } = {}
	): Promise<{ card: Uint8Array; hash: string }> {
		const caps = new Set(d.capabilities);
		if (caps.has('sign-manifest') !== (d.manifestKey !== undefined))
			throw new BridgeError(
				'BAD_PARAMS',
				'a device that signs documents has a manifest key, and no other does',
				0
			);
		o.onWaiting?.();
		const r = await this.call<{ card: string; hash: string }>(
			'/v2/certify-device',
			{
				deviceId: b64u(d.deviceId),
				sigAlg: d.sigAlg,
				mlsSigKey: b64u(d.mlsSigKey),
				receiptKey: b64u(d.receiptKey),
				...(d.manifestKey ? { manifestKey: b64u(d.manifestKey) } : {}),
				capabilities: d.capabilities,
				...(d.expiresAt !== undefined ? { expiresAt: d.expiresAt.toString() } : {}),
				...(d.displayName !== undefined ? { displayName: d.displayName } : {})
			},
			{ timeoutMs: CONFIRM_MS }
		);
		const bytes = unb64u(r.card);
		let card: ReturnType<typeof v2.decodeDeviceCard>;
		try {
			card = v2.decodeDeviceCard(bytes);
		} catch {
			throw new NotYourBridge('the signer returned a card that is not a valid device card');
		}
		const want =
			(caps.has('chat') ? v2.CAPS.chat : 0) |
			(caps.has('receipts') ? v2.CAPS.receipts : 0) |
			(caps.has('sign-manifest') ? v2.CAPS.signManifest : 0);
		if (
			card.account !== this.info?.address ||
			!equalCt(card.deviceId, d.deviceId) ||
			!equalCt(card.receiptKey, d.receiptKey) ||
			!equalCt(card.mlsSigKey, d.mlsSigKey) ||
			card.sigAlg !== d.sigAlg ||
			card.caps !== want ||
			(d.manifestKey ? !equalCt(card.manifestKey, d.manifestKey) : card.manifestKey.length !== 0) ||
			v2.toHex(v2.deviceCardHash(bytes)) !== r.hash.toLowerCase()
		)
			throw new NotYourBridge('the signer returned a card that does not match what was asked');
		return { card: bytes, hash: r.hash.toLowerCase() };
	}

	/** Asks the signer to sign the list of the account's current devices (at most 64 cards, one per device). */
	async signDeviceList(
		l: { seq: bigint; cards: Uint8Array[]; validForSeconds?: bigint },
		o: { onWaiting?: () => void } = {}
	): Promise<Uint8Array> {
		o.onWaiting?.();
		const r = await this.call<{ list: string }>(
			'/v2/sign-device-list',
			{
				seq: l.seq.toString(),
				cards: l.cards.map(b64u),
				...(l.validForSeconds !== undefined
					? { validForSeconds: l.validForSeconds.toString() }
					: {})
			},
			{ timeoutMs: CONFIRM_MS }
		);
		const bytes = unb64u(r.list);
		let list: ReturnType<typeof v2.decodeDeviceList>;
		try {
			list = v2.decodeDeviceList(bytes);
		} catch {
			throw new NotYourBridge('the signer returned a list that is not a valid device list');
		}
		const asked = l.cards.map((c) => v2.toHex(v2.deviceCardHash(c))).sort();
		const got = list.cards.map(v2.toHex).sort();
		if (
			list.account !== this.info?.address ||
			list.seq !== l.seq ||
			asked.length !== got.length ||
			asked.some((h, i) => h !== got[i])
		)
			throw new NotYourBridge('the signer returned a list that does not match what was asked');
		return bytes;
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
