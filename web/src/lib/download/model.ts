// The /d/<docId> page's state machine, with no framework in it. Opening a link does everything: look the document up,
// check it against the chain, show the plain verdict, ask for a password when there is one, and offer one Download
// button. The check is fail-closed: anything that could not be checked is shown as such, never as verified.
import { fromBase64Url, type GatewayClient } from '@liro/gateway-client';
import { downloadCopy } from '../copy/strings.ts';

export interface ProofRow {
	title: string;
	status: 'pass' | 'fail' | 'skip';
	detail: string;
}

export interface FileEntry {
	name: string;
	size: number;
}

export interface Sender {
	/** Self-chosen name, unverified on its own. Absent for an anonymous sender. */
	name?: string;
	address?: string;
}

/** What the public checks found. Present for every outcome except "expired", so Show proof always has something. */
export interface Verdict {
	proof: ProofRow[];
}

export type DocView =
	| ({
			kind: 'ok';
			sender: Sender | null;
			recordedAt: number;
			/** Unix seconds; null when the document has no end date. */
			availableUntil: number | null;
			requiresPassword: boolean;
			/** A document for named members: it opens through the person's own signer, which holds their key. */
			requiresSigner?: boolean;
			/** The bucketed member count for a room document; null for a link-only document. */
			sharedWith: number | null;
			/** Set when a newer version is on chain but not validly signed: the version shown instead. */
			olderVersion?: number;
			/** Set when a newer version was recorded by a different sender (not continuous with the original): the version shown instead. */
			senderChangedFrom?: number;
			/** A team room let another uploader continue the document: who made the latest change. */
			changedBy?: string;
			/** The signer's upload rights: could not be checked, or were removed after this version was recorded. */
			rightsNote?: 'unchecked' | 'removed';
			/** How many files, when known before unlocking (a real document's list lives inside the encrypted body). */
			fileCount?: number;
	  } & Verdict)
	| { kind: 'expired' }
	/** The link has no usable secret (cut off when copied): nothing can be opened, and nothing is wrong with the file. */
	| { kind: 'incomplete' }
	| ({ kind: 'mismatch' } & Verdict)
	| ({ kind: 'unreachable' } & Verdict);

export interface Contents {
	files: FileEntry[];
	message?: string;
	/** Some name holds hidden characters, shown written out. */
	namesWritten?: boolean;
	/** Some names looked the same as one another when the sender sealed them. */
	namesAlike?: boolean;
}

/** Where the page gets its facts. The real one reads the gateway and the chain; tests and the demo use a double. */
export interface DocSource {
	lookup(docId: string, fragment: string): Promise<DocView>;
	/** Opens the contents (file names, message). Throws WrongPassword when the password is not right. */
	unlock(docId: string, fragment: string, password?: string): Promise<Contents>;
	/** Optional: fetch and check ONE file of the list, reading only the chunks that cover it. */
	/** Optional: whether `fetchOne` works for this document (a source can serve some documents and not others). */
	canFetchOne?(docId: string): boolean;
	fetchOne?(
		docId: string,
		fragment: string,
		fileIndex: number,
		opts: {
			password?: string;
			onProgress?: (done: number, total: number) => void;
			signal?: AbortSignal;
		}
	): Promise<{ name: string; blob: Blob }>;
	/** Optional: the previews the sender made of some files, by file index. They are the sender's rendering, not checked against the files. */
	previews?(docId: string, fragment: string): Promise<Map<number, Blob>>;
	/** Optional: forget what was kept for this document (the link secret). */
	release?(docId: string): void;
	/** Mint access and fetch the body; returns the files ready to save. Reports bytes as it goes. */
	fetchFiles(
		docId: string,
		fragment: string,
		opts: {
			password?: string;
			onProgress?: (done: number, total: number) => void;
			signal?: AbortSignal;
		}
	): Promise<Array<{ name: string; blob: Blob }>>;
}

export class WrongPassword extends Error {
	constructor() {
		super('wrong password');
		this.name = 'WrongPassword';
	}
}

export type Phase =
	| 'checking'
	| 'locked'
	| 'ready'
	| 'downloading'
	| 'finishing'
	| 'saved'
	| 'expired'
	| 'incomplete'
	| 'mismatch'
	| 'unreachable'
	| 'failed';

export interface DownloadState {
	phase: Phase;
	view: DocView | null;
	contents: Contents | null;
	passwordError: string | null;
	pct: number;
	files: Array<{ name: string; blob: Blob }>;
	/** True when only one file of a longer list was fetched: the others were not read. */
	savedOne: boolean;
	/** Previews by file index, once they have loaded; never required for anything else. */
	previews: Map<number, Blob>;
	error: string | null;
}

export class DownloadFlow {
	private s: DownloadState = {
		phase: 'checking',
		view: null,
		contents: null,
		passwordError: null,
		pct: 0,
		files: [],
		savedOne: false,
		previews: new Map(),
		error: null
	};
	private listeners = new Set<() => void>();
	private password: string | undefined;
	private ctl: AbortController | null = null;

	constructor(
		private readonly source: DocSource,
		private readonly docId: string,
		private readonly fragment: string
	) {}

	get state(): Readonly<DownloadState> {
		return this.s;
	}
	subscribe(fn: () => void) {
		this.listeners.add(fn);
		return () => void this.listeners.delete(fn);
	}
	private set(p: Partial<DownloadState>) {
		this.s = { ...this.s, ...p };
		for (const l of this.listeners) l();
	}

	async open() {
		this.set({ phase: 'checking', error: null, passwordError: null });
		let view: DocView;
		try {
			view = await this.source.lookup(this.docId, this.fragment);
		} catch {
			// a lookup that threw is a check that could not run
			this.set({
				phase: 'unreachable',
				view: {
					kind: 'unreachable',
					proof: [{ title: 'Reach the record', status: 'fail', detail: 'the lookup failed' }]
				}
			});
			return;
		}
		if (view.kind === 'expired') return this.set({ phase: 'expired', view });
		if (view.kind === 'incomplete') return this.set({ phase: 'incomplete', view });
		if (view.kind === 'mismatch') return this.set({ phase: 'mismatch', view });
		if (view.kind === 'unreachable') return this.set({ phase: 'unreachable', view });
		if (view.requiresPassword || view.requiresSigner) return this.set({ phase: 'locked', view });
		try {
			const contents = await this.source.unlock(this.docId, this.fragment);
			this.set({ phase: 'ready', view, contents });
			void this.loadPreviews();
		} catch {
			this.set({
				phase: 'unreachable',
				view: {
					kind: 'unreachable',
					proof: [
						{ title: 'Open the file list', status: 'fail', detail: 'could not read the contents' }
					]
				}
			});
		}
	}

	/** A document for named members: opens it through the person's own signer (it asks them at its terminal). */
	async unlockWithSigner() {
		if (this.s.phase !== 'locked' || this.s.view?.kind !== 'ok' || !this.s.view.requiresSigner)
			return;
		this.set({ error: null });
		try {
			const contents = await this.source.unlock(this.docId, this.fragment);
			this.set({ phase: 'ready', contents });
			void this.loadPreviews();
		} catch (e) {
			// a refusal or a missing signer says so in its own words; anything else gets one plain sentence
			const said = (e as { userMessage?: unknown }).userMessage;
			this.set({ error: typeof said === 'string' && said ? said : downloadCopy.passwordWrong });
		}
	}

	async submitPassword(text: string) {
		if (this.s.phase !== 'locked' || this.s.view?.kind !== 'ok') return;
		try {
			const contents = await this.source.unlock(this.docId, this.fragment, text);
			this.password = text;
			this.set({ phase: 'ready', contents, passwordError: null });
			void this.loadPreviews();
		} catch (e) {
			// the same sentence for a wrong password and for anything else that stops the unlock: no oracle
			this.set({ passwordError: downloadCopy.passwordWrong });
			void e;
		}
	}

	async download() {
		if (this.s.phase !== 'ready') return;
		const ctl = new AbortController();
		this.ctl = ctl;
		this.set({ phase: 'downloading', pct: 0, error: null });
		try {
			const files = await this.source.fetchFiles(this.docId, this.fragment, {
				...(this.password !== undefined ? { password: this.password } : {}),
				signal: ctl.signal,
				onProgress: (done, total) => {
					const pct = total ? Math.min(99, Math.floor((done / total) * 100)) : 0;
					this.set({ pct, phase: done >= total ? 'finishing' : 'downloading' });
				}
			});
			// the files are released only here, after the last check passed
			this.set({ phase: 'saved', files, pct: 100 });
		} catch (e) {
			if (ctl.signal.aborted) return this.set({ phase: 'ready' });
			// nothing partial is kept
			this.set({ phase: 'failed', files: [], error: downloadCopy.downloadFailed });
			void e;
		}
	}

	/** Whether the source can fetch a single file of the list. */
	get canFetchOne(): boolean {
		return (
			this.source.fetchOne !== undefined &&
			(this.source.canFetchOne?.(this.docId) ?? true) &&
			(this.s.contents?.files.length ?? 0) > 1
		);
	}

	/** Fetches and checks one file of the list; the others are not read. */
	async downloadOne(i: number) {
		if (this.s.phase !== 'ready' || !this.source.fetchOne) return;
		const ctl = new AbortController();
		this.ctl = ctl;
		this.set({ phase: 'downloading', pct: 0, error: null });
		try {
			const file = await this.source.fetchOne(this.docId, this.fragment, i, {
				...(this.password !== undefined ? { password: this.password } : {}),
				signal: ctl.signal,
				onProgress: (done, total) => {
					const pct = total ? Math.min(99, Math.floor((done / total) * 100)) : 0;
					this.set({ pct, phase: done >= total ? 'finishing' : 'downloading' });
				}
			});
			this.set({ phase: 'saved', files: [file], savedOne: true, pct: 100 });
		} catch {
			if (ctl.signal.aborted) return this.set({ phase: 'ready' });
			this.set({ phase: 'failed', files: [], error: downloadCopy.downloadFailed });
		}
	}

	/** After saving one file: back to the list, to choose another or take everything. */
	backToList() {
		if (this.s.phase === 'saved' && this.s.savedOne)
			this.set({ phase: 'ready', files: [], savedOne: false });
	}

	cancel() {
		this.ctl?.abort(new Error('cancelled'));
	}

	private disposed = false;

	/** Previews are a courtesy that loads after the list: a failure shows no preview and changes nothing else. */
	private async loadPreviews() {
		if (!this.source.previews) return;
		try {
			const previews = await this.source.previews(this.docId, this.fragment);
			if (!this.disposed && previews.size > 0) this.set({ previews });
		} catch {
			/* no previews */
		}
	}

	/** The page is going away: forget the link secret held for this document. */
	dispose() {
		this.disposed = true;
		this.source.release?.(this.docId);
	}
}

/** The fragment of a link (`#k=<secret>`) as the raw secret bytes, or null if it is not one. */
export function secretFromFragment(fragment: string): Uint8Array | null {
	const m = /^#?k=([A-Za-z0-9_-]{43})$/.exec(fragment);
	if (!m) return null;
	try {
		const b = fromBase64Url(m[1] as string);
		return b.length === 32 ? b : null;
	} catch {
		return null;
	}
}

export type { GatewayClient };

/** The verdict the page shows, as a value a test can check: never 'authentic' for anything that could not be fully checked. */
export type VerdictKind = 'authentic' | 'partial' | 'not-verified' | 'unavailable';

export function verdictOf(view: DocView): VerdictKind {
	switch (view.kind) {
		case 'ok':
			// the signer's upload rights could not be checked: nothing failed, but it is not authentic either
			return view.rightsNote === 'unchecked' ? 'partial' : 'authentic';
		case 'unreachable':
			return 'partial';
		case 'mismatch':
			return 'not-verified';
		case 'expired':
		case 'incomplete':
			return 'unavailable';
	}
}
