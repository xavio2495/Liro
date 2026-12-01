import { evmToQorAddress } from '@liro/envelope';

export type Hex = `0x${string}`;

interface Pos {
	blockNumber: bigint;
	logIndex: number;
	txHash: Hex;
	/** Unix seconds of the block, taken from the log itself (the gateway sends it with every log). */
	timestamp?: bigint;
}
export type RoomEvent =
	| ({
			kind: 'DocumentRegistered';
			docId: Hex;
			uploader: Hex;
			manifestHash: Hex;
			bodyHash: Hex;
			uri: string;
			memberSetDigest: Hex;
			epoch: bigint;
	  } & Pos)
	| ({
			kind: 'GrantIssued';
			docId: Hex;
			recipient: Hex;
			bodyHash: Hex;
			uri: string;
			epoch: bigint;
			expiry: bigint;
	  } & Pos)
	| ({ kind: 'Accessed'; docId: Hex; recipient: Hex; bodyHash: Hex; epoch: bigint } & Pos)
	| ({ kind: 'Revoked'; docId: Hex; recipient: Hex; epoch: bigint } & Pos);

export type Registration = Extract<RoomEvent, { kind: 'DocumentRegistered' }>;

/** Why a grant is or is not live, derived from the log. The contract's hasAccess() stays the source of truth. */
export type GrantStatus = 'live' | 'revoked' | 'superseded' | 'expired';

export interface GrantView {
	recipient: Hex;
	recipientQor: string;
	epoch: bigint;
	expiry: bigint;
	issuedBlock: bigint;
	status: GrantStatus;
	/** One line a person can read. */
	note: string;
}

export interface EpochView {
	epoch: bigint;
	memberSetDigest?: Hex;
	/** Everyone who was granted access at this epoch (past grants included). */
	recipients: string[];
}

export interface DocView {
	docId: Hex;
	current: Registration;
	history: Registration[];
	grants: GrantView[];
	epochs: EpochView[];
}

export interface AuditRow {
	kind: RoomEvent['kind'];
	blockNumber: bigint;
	logIndex: number;
	txHash: Hex;
	docId: Hex;
	/** Unix seconds of the block, when the log carried it. */
	timestamp?: bigint;
	/** qor1 address of whoever the event is about. */
	actor: string;
	detail: string;
}

export interface RoomView {
	documents: DocView[];
	audit: AuditRow[];
}

const order = (a: Pos, b: Pos) =>
	a.blockNumber === b.blockNumber
		? a.logIndex - b.logIndex
		: a.blockNumber < b.blockNumber
			? -1
			: 1;

const toQor = (evm: Hex): string => {
	try {
		return evmToQorAddress(evm);
	} catch {
		return evm; // never hide an address we could not convert
	}
};

/** Unix seconds up to the year 9999 print as ISO dates; anything later (uint64 max is the usual "never") prints as far future. */
const YEAR_9999 = 253_402_300_799n;
export function fmtExpiry(expiry: bigint): string {
	if (expiry === 0n) return 'no expiry';
	if (expiry > YEAR_9999) return 'never (far future)';
	return new Date(Number(expiry) * 1000).toISOString().replace('.000Z', 'Z');
}

export const shortHex = (h: string, head = 8, tail = 6): string =>
	h.length <= head + tail + 1 ? h : `${h.slice(0, head)}…${h.slice(-tail)}`;

/**
 * Fold the event log into documents, grants (latest per recipient) and an audit trail, in ONE pass over the
 * sorted events (the work grows with the number of events, not with documents x events).
 * A higher-epoch DocumentRegistered supersedes every older grant (the contract's hasAccess agrees);
 * a Revoked event after the latest GrantIssued revokes it; expiry is checked against `nowSec`.
 */
export function buildRoom(events: readonly RoomEvent[], nowSec: bigint): RoomView {
	const sorted = [...events].sort(order);

	interface DocState {
		regs: Registration[];
		/** latest grant per recipient (lower-cased 0x), in the order each recipient was first granted */
		grants: Map<string, { event: Extract<RoomEvent, { kind: 'GrantIssued' }>; revoked: boolean }>;
		epochs: Set<bigint>;
		recipientsByEpoch: Map<bigint, Set<string>>;
	}
	const docs = new Map<Hex, DocState>();
	const stateOf = (id: Hex): DocState => {
		let d = docs.get(id);
		if (!d) {
			d = { regs: [], grants: new Map(), epochs: new Set(), recipientsByEpoch: new Map() };
			docs.set(id, d);
		}
		return d;
	};

	for (const e of sorted) {
		if (e.kind === 'DocumentRegistered') {
			const d = stateOf(e.docId);
			d.regs.push(e);
			d.epochs.add(e.epoch);
		} else if (e.kind === 'GrantIssued') {
			const d = stateOf(e.docId);
			d.grants.set(e.recipient.toLowerCase(), { event: e, revoked: false });
			d.epochs.add(e.epoch);
			let set = d.recipientsByEpoch.get(e.epoch);
			if (!set) d.recipientsByEpoch.set(e.epoch, (set = new Set()));
			set.add(toQor(e.recipient));
		} else if (e.kind === 'Revoked') {
			const g = stateOf(e.docId).grants.get(e.recipient.toLowerCase());
			if (g) g.revoked = true;
		}
	}

	const documents: DocView[] = [];
	for (const [docId, d] of docs) {
		if (d.regs.length === 0) continue; // events for a document the log never saw registered
		const current = d.regs[d.regs.length - 1] as Registration;
		const grants: GrantView[] = [];
		for (const { event: g, revoked } of d.grants.values()) {
			let status: GrantStatus = 'live';
			let note = `granted at epoch ${g.epoch}`;
			if (revoked) {
				status = 'revoked';
				note = 'revoked by the owner';
			} else if (g.epoch < current.epoch) {
				status = 'superseded';
				note = `issued at epoch ${g.epoch}; the room is at epoch ${current.epoch}, so it was invalidated`;
			} else if (g.expiry !== 0n && nowSec > g.expiry) {
				status = 'expired';
				note = `expired at ${fmtExpiry(g.expiry)}`;
			} else if (g.expiry !== 0n) {
				note = `granted at epoch ${g.epoch}, expires ${fmtExpiry(g.expiry)}`;
			}
			grants.push({
				recipient: g.recipient,
				recipientQor: toQor(g.recipient),
				epoch: g.epoch,
				expiry: g.expiry,
				issuedBlock: g.blockNumber,
				status,
				note
			});
		}
		const epochs = [...d.epochs]
			.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
			.map((epoch): EpochView => {
				const digest = d.regs.find((r) => r.epoch === epoch)?.memberSetDigest;
				return {
					epoch,
					...(digest ? { memberSetDigest: digest } : {}),
					recipients: [...(d.recipientsByEpoch.get(epoch) ?? [])].sort()
				};
			});
		documents.push({ docId, current, history: d.regs, grants, epochs });
	}

	const audit: AuditRow[] = sorted
		.map((e): AuditRow => {
			const base = {
				kind: e.kind,
				blockNumber: e.blockNumber,
				logIndex: e.logIndex,
				txHash: e.txHash,
				docId: e.docId,
				...(e.timestamp !== undefined ? { timestamp: e.timestamp } : {})
			};
			switch (e.kind) {
				case 'DocumentRegistered':
					return {
						...base,
						actor: toQor(e.uploader),
						detail: `epoch ${e.epoch}, manifest ${shortHex(e.manifestHash)}`
					};
				case 'GrantIssued':
					return {
						...base,
						actor: toQor(e.recipient),
						detail: `epoch ${e.epoch}, ${e.expiry === 0n ? 'no expiry' : `expires ${fmtExpiry(e.expiry)}`}`
					};
				case 'Accessed':
					return {
						...base,
						actor: toQor(e.recipient),
						detail: `reported fetching epoch ${e.epoch}, body ${shortHex(e.bodyHash)}`
					};
				case 'Revoked':
					return {
						...base,
						actor: toQor(e.recipient),
						detail: `revoked the grant of epoch ${e.epoch}`
					};
			}
		})
		.reverse();

	return { documents, audit };
}
