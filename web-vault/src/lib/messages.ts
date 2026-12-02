// The vault's door (SPEC-VAULT §7). A page may talk to the vault only through a window it opened and only from the one app
// origin the vault was built for. The first message is checked by origin and source; everything after travels on a
// MessageChannel port the vault hands to that origin alone. Every request is parsed strictly: a known type, exactly its
// fields, bytes of exact lengths, nothing oversized. A request that fails any of it is dropped with one word, never acted on.
export const PROTOCOL_VERSION = 1;
export const MAX_ENVELOPE_BYTES = 4 * 1024 * 1024;

export interface HelloEvent {
	origin: string;
	source: unknown;
	data: unknown;
}

/** Whether a first message may open a channel: from the app's exact origin, from the window that opened the vault. */
export function acceptHello(ev: HelloEvent, appOrigin: string, opener: unknown): boolean {
	if (ev.origin !== appOrigin) return false;
	if (opener === null || opener === undefined || ev.source !== opener) return false;
	const d = ev.data as { type?: unknown; version?: unknown } | null;
	return !!d && typeof d === 'object' && d.type === 'hello' && d.version === PROTOCOL_VERSION;
}

const isBytes = (v: unknown, n?: number): v is Uint8Array =>
	v instanceof Uint8Array && (n === undefined || v.length === n);
const isHex64 = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);

export type VaultRequest =
	| { type: 'status' }
	| { type: 'enrol-begin' }
	| {
			type: 'enrol-finish';
			wrappedSeed: Uint8Array;
			deviceCard: Uint8Array;
			cardHash: Uint8Array;
			deviceList: Uint8Array;
			listSeq: bigint;
			sealKeyHash: Uint8Array;
			expiresAt: bigint;
	  }
	| { type: 'open'; docId: string; envelope: Uint8Array }
	| {
			type: 'sign-receipt';
			roomId: Uint8Array;
			docId: Uint8Array;
			contentId: Uint8Array;
			kind: 1 | 2;
			ts: bigint;
	  }
	| { type: 'reset' };

export type Parsed = { ok: true; id: number; req: VaultRequest } | { ok: false; reason: string };

const FIELDS: Record<VaultRequest['type'], readonly string[]> = {
	status: [],
	'enrol-begin': [],
	'enrol-finish': [
		'wrappedSeed',
		'deviceCard',
		'cardHash',
		'deviceList',
		'listSeq',
		'sealKeyHash',
		'expiresAt'
	],
	open: ['docId', 'envelope'],
	'sign-receipt': ['roomId', 'docId', 'contentId', 'kind', 'ts'],
	reset: []
};

/** Parses one request off the channel. `id` pairs the answer with the question. */
export function parseRequest(data: unknown): Parsed {
	if (!data || typeof data !== 'object' || Array.isArray(data))
		return { ok: false, reason: 'not an object' };
	const d = data as Record<string, unknown>;
	const { id, type } = d;
	if (typeof id !== 'number' || !Number.isSafeInteger(id) || id < 0)
		return { ok: false, reason: 'bad id' };
	if (typeof type !== 'string' || !Object.hasOwn(FIELDS, type))
		return { ok: false, reason: 'unknown type' };
	const allowed = new Set(['id', 'type', ...(FIELDS[type as VaultRequest['type']] as string[])]);
	for (const k of Object.keys(d))
		if (!allowed.has(k)) return { ok: false, reason: 'unknown field' };
	const bad = (reason: string): Parsed => ({ ok: false, reason });
	switch (type) {
		case 'status':
		case 'enrol-begin':
		case 'reset':
			return { ok: true, id, req: { type } };
		case 'enrol-finish':
			if (!isBytes(d.wrappedSeed, 1628)) return bad('wrappedSeed');
			if (!isBytes(d.deviceCard) || d.deviceCard.length > 16_384) return bad('deviceCard');
			if (!isBytes(d.cardHash, 32)) return bad('cardHash');
			if (!isBytes(d.deviceList) || d.deviceList.length > 65_536) return bad('deviceList');
			if (typeof d.listSeq !== 'bigint' || d.listSeq < 0n) return bad('listSeq');
			if (!isBytes(d.sealKeyHash, 32)) return bad('sealKeyHash');
			if (typeof d.expiresAt !== 'bigint' || d.expiresAt < 0n) return bad('expiresAt');
			return {
				ok: true,
				id,
				req: {
					type,
					wrappedSeed: d.wrappedSeed,
					deviceCard: d.deviceCard,
					cardHash: d.cardHash,
					deviceList: d.deviceList,
					listSeq: d.listSeq,
					sealKeyHash: d.sealKeyHash,
					expiresAt: d.expiresAt
				}
			};
		case 'open':
			if (!isHex64(d.docId)) return bad('docId');
			if (!isBytes(d.envelope) || d.envelope.length === 0 || d.envelope.length > MAX_ENVELOPE_BYTES)
				return bad('envelope');
			return { ok: true, id, req: { type, docId: d.docId, envelope: d.envelope } };
		case 'sign-receipt':
			if (!isBytes(d.roomId, 32) || !isBytes(d.docId, 32) || !isBytes(d.contentId, 16))
				return bad('ids');
			if (d.kind !== 1 && d.kind !== 2) return bad('kind');
			if (typeof d.ts !== 'bigint' || d.ts < 0n) return bad('ts');
			return {
				ok: true,
				id,
				req: {
					type,
					roomId: d.roomId,
					docId: d.docId,
					contentId: d.contentId,
					kind: d.kind,
					ts: d.ts
				}
			};
		default:
			return bad('unknown type');
	}
}
