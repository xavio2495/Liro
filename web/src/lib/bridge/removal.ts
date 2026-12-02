// Removing someone from a document through the local signer (SPEC-BRIDGE §6.6a), in the order product-head fixed: step 1,
// `revoke` (the leaf is refused for every version of the document the moment it is recorded); step 2, a re-keyed version of the
// document, anchored with `anchor` (one `anchorBatch` for several documents of one room). What the signer answers is shape-checked
// here and never taken as the last word: the removal model (share/removal.ts) confirms both on the chain itself.
import { BridgeClient, BridgeError, CONFIRM_MS, NotYourBridge } from './client.ts';
import { b64u } from './crypto.ts';

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const bad = (m: string) => new BridgeError('BAD_PARAMS', m, 0);
const wrong = (m: string) => new NotYourBridge(`the signer's answer was not as expected: ${m}`);

/** A confirmed transaction can wait on the person (up to 120 s), then on inclusion, retried up to three times. */
export const REMOVE_MS = CONFIRM_MS + 190_000;
export const MAX_REVOKE_LEAVES = 256;
export const MAX_ANCHOR_BATCH = 64;

export const REVOKE_STATUS = ['removed (recorded on QoreChain)', 'pending', 'sent'] as const;
export type RevokeStatus = (typeof REVOKE_STATUS)[number];

export interface RevokeResult {
	status: RevokeStatus;
	txHash?: string;
	block?: bigint;
	attempts: number;
	/** Per leaf, in the order sent: whether the signer read the revocation back from the chain. */
	recorded: boolean[];
	meaning: string;
}

const TX = /^0x[0-9a-fA-F]{64}$/;
const checkTx = (v: unknown, what: string): string | undefined => {
	if (v === undefined || v === null) return undefined;
	if (typeof v !== 'string' || !TX.test(v)) throw wrong(`${what} is not a transaction hash`);
	return v.toLowerCase();
};
const attemptsOf = (v: unknown): number => {
	const n = typeof v === 'number' ? v : Number.NaN;
	if (!Number.isInteger(n) || n < 1 || n > 10)
		throw wrong('the number of attempts is not plausible');
	return n;
};
const blockOf = (v: unknown): bigint | undefined => {
	if (v === undefined || v === null) return undefined;
	try {
		const b = BigInt(v as string | number);
		if (b < 0n) throw new Error('negative');
		return b;
	} catch {
		throw wrong('the block is not a number');
	}
};

/** Step 1: asks the signer to record that these leaves are refused for this document. The person answers in the terminal. */
export async function revokeLeaves(
	c: BridgeClient,
	i: { room: Uint8Array; doc: Uint8Array; leaves: Uint8Array[] },
	o: { onWaiting?: () => void } = {}
): Promise<RevokeResult> {
	if (i.room.length !== 32 || i.doc.length !== 32) throw bad('a room and a document are 32 bytes');
	if (i.leaves.length < 1 || i.leaves.length > MAX_REVOKE_LEAVES)
		throw bad(`one to ${MAX_REVOKE_LEAVES} leaves at a time`);
	if (i.leaves.some((l) => l.length !== 32 || l.every((x) => x === 0)))
		throw bad('a leaf is 32 bytes and not zero');
	if (new Set(i.leaves.map(hex)).size !== i.leaves.length) throw bad('a leaf is listed twice');
	o.onWaiting?.();
	const r = await c.call<{
		status: string;
		txHash?: unknown;
		block?: unknown;
		attempts?: unknown;
		recorded?: unknown;
		meaning?: unknown;
	}>(
		'/v2/revoke',
		{ room: hex(i.room), doc: hex(i.doc), leaves: i.leaves.map(hex) },
		{ timeoutMs: REMOVE_MS }
	);
	if (!(REVOKE_STATUS as readonly string[]).includes(r.status)) throw wrong('an unknown status');
	if (
		!Array.isArray(r.recorded) ||
		r.recorded.length !== i.leaves.length ||
		r.recorded.some((x) => typeof x !== 'boolean')
	)
		throw wrong('"recorded" does not match the leaves sent');
	const recorded = r.recorded as boolean[];
	// the signer says "removed" only when it read every revocation back
	if (r.status === REVOKE_STATUS[0] && !recorded.every(Boolean))
		throw wrong('it says removed while not every leaf was read back');
	const txHash = checkTx(r.txHash, 'the transaction');
	const block = blockOf(r.block);
	return {
		status: r.status as RevokeStatus,
		...(txHash ? { txHash } : {}),
		...(block !== undefined ? { block } : {}),
		attempts: attemptsOf(r.attempts),
		recorded,
		meaning: typeof r.meaning === 'string' ? r.meaning : ''
	};
}

export interface AnchorResult {
	txHash?: string;
	block?: bigint;
	attempts: number;
	/** The signer's own read-back: true, false ("a different version was recorded") or "pending" (not included yet). */
	anchoredMatches: boolean | 'pending';
	note?: string;
}

/**
 * Step 2: anchors manifests the signer signed in this session: one for one document, up to 64 of ONE room as one
 * `anchorBatch` (all or none). The page names only hashes; the signer takes everything else from its own record.
 */
export async function anchorManifests(
	c: BridgeClient,
	hashes: Uint8Array[],
	o: { onWaiting?: () => void } = {}
): Promise<AnchorResult> {
	if (hashes.length < 1 || hashes.length > MAX_ANCHOR_BATCH)
		throw bad(`one to ${MAX_ANCHOR_BATCH} manifests at a time`);
	if (hashes.some((h) => h.length !== 32)) throw bad('a manifest hash is 32 bytes');
	if (new Set(hashes.map(hex)).size !== hashes.length) throw bad('a manifest is listed twice');
	o.onWaiting?.();
	const body =
		hashes.length === 1
			? { manifestHash: b64u(hashes[0] as Uint8Array) }
			: { manifestHashes: hashes.map(b64u) };
	const r = await c.call<{
		txHash?: unknown;
		block?: unknown;
		attempts?: unknown;
		anchoredMatches?: unknown;
		note?: unknown;
		perDocument?: unknown;
	}>('/v2/anchor', body, { timeoutMs: REMOVE_MS });
	const m = r.anchoredMatches;
	if (m !== true && m !== false && m !== 'pending')
		throw wrong('"anchoredMatches" is not true, false or "pending"');
	if (
		r.perDocument !== undefined &&
		(!Array.isArray(r.perDocument) || r.perDocument.length !== hashes.length)
	)
		throw wrong('"perDocument" does not match the manifests sent');
	const txHash = checkTx(r.txHash, 'the transaction');
	const block = blockOf(r.block);
	return {
		...(txHash ? { txHash } : {}),
		...(block !== undefined ? { block } : {}),
		attempts: r.attempts === undefined ? 1 : attemptsOf(r.attempts),
		anchoredMatches: m,
		...(typeof r.note === 'string' ? { note: r.note } : {})
	};
}
