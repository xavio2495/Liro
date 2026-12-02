// Removing someone from documents (product-head's final order, 2026-12-02): STEP 1 revoke (recorded on the chain at once, for
// every version of the document); STEP 2 a re-keyed version without them, registered with the gateway and anchored (one batch
// for several documents of one room), after which the gateway refuses the old version; then the old blob is deleted. The
// signer's answers are not the last word: each step is confirmed by reading the chain. Retries are automatic where a retry is
// safe (a node that cannot be reached) and never where the person said no. Everything the person sees is in COPY.
import { BridgeError } from '../bridge/client.ts';
import type { AnchorResult, RevokeResult } from '../bridge/removal.ts';

export const COPY = {
	removed: 'Removed (recorded on QoreChain)',
	pending: 'New version pending',
	pendingDetail:
		"Until the new version is recorded, they can't fetch through Liro, but anything they already downloaded stays readable to them.",
	done: 'The new version is recorded on QoreChain',
	doneDetail: 'Anything they downloaded before stays readable to them.',
	notRecorded: 'The removal was sent but is not recorded on QoreChain yet. Try again in a moment.',
	notConfirmed:
		'The new version was sent but is not confirmed on QoreChain yet. Try again in a moment.',
	different: 'A different version was recorded for this document.'
} as const;

export interface RemovalDoc {
	docId: Uint8Array;
	/** The leaves of the people being removed, in this document's member tree. */
	leaves: Uint8Array[];
	label: string;
}
export interface Rekeyed {
	manifestHash: Uint8Array;
	epoch: bigint;
	/** Registers the new epoch with the gateway (it stays unanchored there until the chain matches). */
	registerWithGateway(): Promise<void>;
	/** Deletes the old blob once the new version is recorded. */
	deleteOldBlob(): Promise<void>;
}
export interface RemovalDeps {
	revoke(doc: RemovalDoc): Promise<RevokeResult>;
	/** Whether every leaf is revoked on the chain for this document. */
	isRevoked(doc: RemovalDoc): Promise<boolean>;
	/** Seals the next epoch of the document without the removed people (uploading its new body). */
	rekey(doc: RemovalDoc): Promise<Rekeyed>;
	anchor(manifestHashes: Uint8Array[]): Promise<AnchorResult>;
	/** The version the chain records now for the document. */
	readAnchored(doc: RemovalDoc): Promise<{ epoch: bigint; manifestHash: Uint8Array } | null>;
	sleep(ms: number): Promise<void>;
	pollMs?: number;
	maxPolls?: number;
	maxAnchorAttempts?: number;
	backoffMs?: number;
}

export type DocPhase = 'waiting' | 'revoking' | 'removed' | 'rekeying' | 'rekeyed' | 'recorded';
export type RemovalPhase = 'idle' | 'running' | 'removed' | 'pending' | 'done' | 'failed';
export interface RemovalState {
	phase: RemovalPhase;
	docs: Array<{ label: string; phase: DocPhase }>;
	headline: string | null;
	detail: string | null;
	error: string | null;
	warnings: string[];
}

const equal = (a: Uint8Array, b: Uint8Array) =>
	a.length === b.length && a.every((x, i) => x === b[i]);

/** A refusal (the person said no, the signer would not, the request was wrong) is final; an unreachable node is retried. */
const isRefusal = (e: unknown) => e instanceof BridgeError && e.status >= 400 && e.status < 500;
const messageOf = (e: unknown) =>
	e instanceof Error && e.message ? e.message : 'something went wrong';

export class RemovalModel {
	state: RemovalState;
	private running = false;
	private rekeyed: Array<Rekeyed | undefined>;
	private listeners = new Set<(s: RemovalState) => void>();

	constructor(
		private readonly docs: RemovalDoc[],
		private readonly deps: RemovalDeps
	) {
		this.rekeyed = docs.map(() => undefined);
		this.state = {
			phase: 'idle',
			docs: docs.map((d) => ({ label: d.label, phase: 'waiting' as DocPhase })),
			headline: null,
			detail: null,
			error: null,
			warnings: []
		};
	}

	subscribe(f: (s: RemovalState) => void): () => void {
		this.listeners.add(f);
		return () => this.listeners.delete(f);
	}
	private set(patch: Partial<RemovalState>) {
		this.state = { ...this.state, ...patch };
		for (const f of this.listeners) f(this.state);
	}
	private doc(i: number, phase: DocPhase) {
		this.set({ docs: this.state.docs.map((d, k) => (k === i ? { ...d, phase } : d)) });
	}

	/** Runs every step that is not done. Safe to call again after a failure: what is recorded is read, not repeated. */
	async run(): Promise<void> {
		if (this.running) return;
		this.running = true;
		this.set({ phase: 'running', error: null });
		try {
			await this.stepRevoke();
			await this.stepRekey();
			await this.stepAnchor();
			await this.stepFinish();
		} catch (e) {
			this.set({ phase: 'failed', error: messageOf(e) });
		} finally {
			this.running = false;
		}
	}
	retry = () => this.run();

	private async stepRevoke() {
		for (let i = 0; i < this.docs.length; i++) {
			const doc = this.docs[i] as RemovalDoc;
			if (this.state.docs[i]?.phase !== 'waiting') continue;
			// already recorded (a retry, or someone else did it): nothing to ask
			if (await this.deps.isRevoked(doc)) {
				this.doc(i, 'removed');
				continue;
			}
			this.doc(i, 'revoking');
			let r: RevokeResult;
			try {
				r = await this.deps.revoke(doc);
			} catch (e) {
				this.doc(i, 'waiting');
				throw e;
			}
			if (r.status !== 'removed (recorded on QoreChain)') await this.pollRevoked(i, doc);
			this.doc(i, 'removed');
		}
		this.set({ phase: 'removed', headline: COPY.removed, detail: null });
	}

	private async pollRevoked(i: number, doc: RemovalDoc) {
		const polls = this.deps.maxPolls ?? 10;
		for (let n = 0; n < polls; n++) {
			await this.deps.sleep(this.deps.pollMs ?? 3000);
			if (await this.deps.isRevoked(doc)) return;
		}
		this.doc(i, 'waiting');
		throw new Error(COPY.notRecorded);
	}

	private async stepRekey() {
		for (let i = 0; i < this.docs.length; i++) {
			if (this.rekeyed[i]) continue;
			const doc = this.docs[i] as RemovalDoc;
			this.doc(i, 'rekeying');
			try {
				const r = await this.deps.rekey(doc);
				await r.registerWithGateway();
				this.rekeyed[i] = r;
			} catch (e) {
				this.doc(i, 'removed');
				throw e;
			}
			this.doc(i, 'rekeyed');
		}
	}

	/** Whether the chain already records each document's new version. A different version at that epoch is final. */
	private async recorded(): Promise<boolean> {
		let all = true;
		for (let i = 0; i < this.docs.length; i++) {
			const r = this.rekeyed[i] as Rekeyed;
			const now = await this.deps.readAnchored(this.docs[i] as RemovalDoc);
			if (!now || now.epoch < r.epoch) all = false;
			else if (now.epoch === r.epoch && !equal(now.manifestHash, r.manifestHash))
				throw new Error(COPY.different);
			else if (now.epoch > r.epoch) throw new Error(COPY.different);
		}
		return all;
	}

	private async stepAnchor() {
		this.set({ phase: 'pending', headline: COPY.pending, detail: COPY.pendingDetail });
		if (await this.recorded()) return;
		const hashes = this.rekeyed.map((r) => (r as Rekeyed).manifestHash);
		const attempts = this.deps.maxAnchorAttempts ?? 4;
		let result: AnchorResult | undefined;
		for (let a = 1; a <= attempts; a++) {
			try {
				result = await this.deps.anchor(hashes);
				break;
			} catch (e) {
				if (isRefusal(e) || a === attempts) throw e;
				await this.deps.sleep((this.deps.backoffMs ?? 2000) * a);
			}
		}
		if (result?.anchoredMatches === false) throw new Error(COPY.different);
		// the signer's "true" is confirmed on the chain; "pending" waits for it
		const polls = this.deps.maxPolls ?? 10;
		for (let n = 0; n < polls; n++) {
			if (await this.recorded()) return;
			await this.deps.sleep(this.deps.pollMs ?? 3000);
		}
		throw new Error(COPY.notConfirmed);
	}

	private async stepFinish() {
		for (let i = 0; i < this.docs.length; i++) this.doc(i, 'recorded');
		const warnings: string[] = [];
		for (let i = 0; i < this.docs.length; i++) {
			try {
				await (this.rekeyed[i] as Rekeyed).deleteOldBlob();
			} catch {
				// the gateway refuses the old version already: a copy that could not be deleted now is only storage
				warnings.push(`The old copy of ${this.docs[i]?.label} was not deleted yet.`);
			}
		}
		this.set({ phase: 'done', headline: COPY.done, detail: COPY.doneDetail, warnings });
	}
}
