// The Send screen's state machine, with no framework in it so it can be tested directly. The page subscribes to it and
// copies the snapshot into reactive state. Phases: empty -> ready -> sending -> recording -> done, or error (which
// can be retried from where it stopped: the sealed data and the upload are kept, and the uploader resumes from the
// parts the storage already holds).
import { fileNameKey, showFileName, takeFileName } from '@liro/envelope/file-name';
import {
	type ConfigResponse,
	toBase64Url,
	type GatewayClient,
	GatewayError,
	startUpload,
	uploadBlob,
	verifierOf
} from '@liro/gateway-client';
import { sendCopy, sendErrors } from '../copy/strings.ts';
import {
	type BlobSpool,
	memorySpool,
	type PickedFile,
	type SealedTransfer,
	type SendEngine
} from './engine.ts';
import { sealedPeople } from './sealedFor.ts';
import { generatePassphrase } from './passphrase.ts';
import type { ResumedSend, ResumeStore } from './resumeStore.ts';

export type Phase = 'empty' | 'ready' | 'sending' | 'recording' | 'done' | 'error';
export type ErrorKind = 'tooLarge' | 'unreachable' | 'tooMany' | 'notRecorded' | 'generic';

export interface SendResult {
	/** Path and fragment of the link, without the site origin. */
	path: string;
	passphrase?: string;
	/** Unix seconds: when the file stops being available. */
	availableUntil: number;
	/** Unix seconds from the chain. */
	recordedAt: number;
	deleteToken: string;
	/** The sender's key for download notices from the relay; never leaves this device except to the relay. */
	watchToken: string;
	/** The accounts this send was sealed for (none for a link). */
	sentTo: string[];
	/** The body blob, which the relay watches. */
	bodyBlobId: string;
	blobIds: string[];
}

export interface FlowState {
	phase: Phase;
	files: PickedFile[];
	mode: 'link' | 'people';
	people: string[];
	ttlDays: number;
	passwordOn: boolean;
	downloadLimit: number | null;
	message: string;
	uploadedBytes: number;
	totalBytes: number;
	startedAtMs: number | null;
	error: { kind: ErrorKind; message: string } | null;
	fileError: string | null;
	result: SendResult | null;
	config: ConfigResponse | null;
	/** A send this browser kept from an earlier visit, which can be finished or discarded. */
	resumable: {
		savedAt: number;
		files: Array<{ name: string; size: number }>;
		bytes: number;
		sealedFor: SealedFor | null;
	} | null;
	/** False when this browser cannot keep the send safe if the page closes: the page then asks to keep it open. */
	canResume: boolean;
	/** Sends given up after someone may have been asked to publish them. */
	earlier: EarlierSend[];
	/** Whom, and which room, the send to people now held was sealed for. */
	sealedFor: SealedFor | null;
}

export interface SealedFor {
	people: Array<{ account: string; name: string | null }>;
	room: string | null;
}

/** What a sealed send to people names; a send kept before the names were written down lists its accounts only. */
function sealedForOf(
	sealed: SealedTransfer,
	mode: 'link' | 'people',
	people: readonly string[]
): SealedFor | null {
	if (mode !== 'people') return null;
	const named = sealedPeople(sealed);
	const room = sealed.record?.roomId;
	return {
		people: named
			? named.map(([account, name]) => ({ account, name: name || null }))
			: people.map((account) => ({ account, name: null })),
		room: typeof room === 'string' ? room : null
	};
}

export interface EarlierSend {
	docId: string;
	/** What the chain was last seen to hold of it. */
	chain: 'unchecked' | 'checking' | 'recorded' | 'absent' | 'unread';
	files: 'kept' | 'deleting' | 'deleted' | 'failed';
}

/** What one attempt left behind, for giving it up. */
interface Attempt {
	sealed: SealedTransfer;
	upload: { uploadId: string; uploadCap: string } | null;
	blobIds: string[];
	/** the upload was closed, so there is nothing to stop and the files must be deleted one by one */
	finished: boolean;
	published: boolean;
}

export interface CursorStore {
	save(c: { uploadId: string; uploadCap: string }): void;
	clear(): void;
}
export const memoryCursor = (): CursorStore & {
	value: { uploadId: string; uploadCap: string } | null;
} => {
	const s = {
		value: null as { uploadId: string; uploadCap: string } | null,
		save: (c: { uploadId: string; uploadCap: string }) => void (s.value = c),
		clear: () => void (s.value = null)
	};
	return s;
};

export interface FlowDeps {
	gateway: GatewayClient;
	engine: SendEngine;
	cursor?: CursorStore;
	resume?: ResumeStore;
	sleep?: (ms: number) => Promise<void>;
	now?: () => number;
}

const fmtGb = (bytes: number) =>
	bytes >= 1024 ** 3
		? `${+(bytes / 1024 ** 3).toFixed(1)} GB`
		: `${Math.round(bytes / 1024 ** 2)} MB`;
export const formatSize = (bytes: number) =>
	bytes >= 1024 ** 3
		? `${(bytes / 1024 ** 3).toFixed(1)} GB`
		: bytes >= 1024 ** 2
			? `${(bytes / 1024 ** 2).toFixed(1)} MB`
			: `${Math.max(1, Math.round(bytes / 1024))} KB`;

/** Pure functions of the state, so a reactive page can derive them from its own copy of the snapshot. */
export const canSend = (s: Readonly<FlowState>): boolean =>
	(s.phase === 'ready' || s.phase === 'error') &&
	s.files.length > 0 &&
	(s.mode === 'link' || s.people.length > 0);
export const disabledReason = (s: Readonly<FlowState>): string | null => {
	if (s.files.length === 0) return sendCopy.sendDisabled;
	if (s.mode === 'people' && s.people.length === 0) return sendCopy.sendDisabledPeople;
	return null;
};

export class SendFlow {
	private s: FlowState = {
		phase: 'empty',
		files: [],
		mode: 'link',
		people: [],
		ttlDays: 7,
		passwordOn: false,
		downloadLimit: null,
		message: '',
		uploadedBytes: 0,
		totalBytes: 0,
		startedAtMs: null,
		error: null,
		fileError: null,
		result: null,
		config: null,
		resumable: null,
		canResume: true,
		earlier: [],
		sealedFor: null
	};
	private listeners = new Set<() => void>();
	private ctl: AbortController | null = null;
	private sealed: SealedTransfer | null = null;
	private upload: {
		uploadId: string;
		uploadCap: string;
		expiresAt: number;
		blobs: Awaited<ReturnType<GatewayClient['initUpload']>>['blobs'];
	} | null = null;
	private passphrase: string | undefined;
	private completedAt: number | null = null;
	/** Someone may have been asked to publish what is sealed now. */
	private published = false;
	/** The blobs a continued send had uploaded before, in case its upload can no longer be named. */
	private savedBlobIds: string[] = [];
	private readonly given = new Map<string, Attempt>();
	/** Whether what the screen has set up is exactly what the held send names; absent where nothing is set up beside it. */
	private asSealed: (() => boolean) | null = null;
	/** The screen's setup says how to tell; a send to people is not published while this answers no. */
	requireAsSealed(check: (() => boolean) | null) {
		this.asSealed = check;
	}
	/** Writes to the browser's store, one after another: a clear never overtakes an earlier write. */
	private stored: Promise<void> = Promise.resolve();
	private readonly deps: Required<Omit<FlowDeps, 'cursor' | 'resume'>> & {
		cursor?: CursorStore;
		resume?: ResumeStore;
	};

	constructor(deps: FlowDeps) {
		this.deps = {
			sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
			now: () => Math.floor(Date.now() / 1000),
			...deps
		};
	}

	get state(): Readonly<FlowState> {
		return this.s;
	}
	subscribe(fn: () => void): () => void {
		this.listeners.add(fn);
		return () => void this.listeners.delete(fn);
	}
	private set(patch: Partial<FlowState>) {
		this.s = { ...this.s, ...patch };
		for (const l of this.listeners) l();
	}

	async init() {
		try {
			const config = await this.deps.gateway.config();
			this.set({ config, ttlDays: config.defaultTtlDays });
		} catch {
			this.set({ error: { kind: 'unreachable', message: sendErrors.unreachable } });
		}
		const saved = await this.deps.resume?.load().catch(() => null);
		if (
			saved &&
			((this.deps.engine.needsRecord && !saved.sealed.record) ||
				this.deps.engine.canResume?.(saved.sealed) === false)
		) {
			// kept by an older version of this page, which did not keep what recording needs, or sent a way this one does
			// not: it can never be finished here, so say so once and clear it, rather than offering a Continue that cannot work
			await this.deps.resume?.clear().catch(() => {});
			this.set({ error: { kind: 'generic', message: sendErrors.resumeStale } });
			return;
		}
		if (saved) {
			this.saved = saved;
			this.set({
				resumable: {
					savedAt: saved.savedAt,
					files: saved.request.files,
					bytes: saved.sealed.blobs.reduce((n, b) => n + b.size, 0),
					sealedFor: sealedForOf(saved.sealed, saved.request.mode, saved.request.people)
				}
			});
		}
	}

	private saved: ResumedSend | null = null;
	/** The files listed are those of a send continued from the browser: their names and sizes, not their contents. */
	private fromSaved = false;

	/** Gives the flow the browser's store (found asynchronously); call before `init()`. */
	attachResume(store: ResumeStore | null) {
		if (store) this.deps.resume = store;
		else delete this.deps.resume;
	}

	private keep(write: (store: ResumeStore) => Promise<unknown> | undefined): Promise<void> {
		const store = this.deps.resume;
		this.stored = this.stored.then(async () => {
			if (store) await write(store);
		});
		const done = this.stored;
		this.stored = done.catch(() => {});
		return done;
	}
	private dropKept(): Promise<void> {
		return this.keep((s) => s.clear()).catch(() => {});
	}

	private deleteBlobs(a: Attempt): Promise<unknown> {
		const token = toBase64Url(a.sealed.deleteToken);
		return Promise.all(a.blobIds.map((id) => this.deps.gateway.deleteBlob(id, token)));
	}

	/**
	 * Gives an attempt up. Nobody asked to publish it: its upload is stopped, or its files deleted from storage. Someone may
	 * have been: the files are left and the person is told, because the earlier recipients may yet see it.
	 */
	private release(a: Attempt): Promise<unknown> {
		if (a.published) {
			this.given.set(a.sealed.docId, a);
			this.set({
				earlier: [
					...this.s.earlier.filter((e) => e.docId !== a.sealed.docId),
					{ docId: a.sealed.docId, chain: 'unchecked', files: 'kept' }
				]
			});
			return Promise.resolve();
		}
		const drop = () => this.deleteBlobs(a).catch(() => {});
		if (!a.upload || a.finished) return drop();
		// a kept send does not say whether its upload was closed: stop it, then delete whatever of it is stored
		return this.deps.gateway
			.abortUpload(a.upload.uploadId, a.upload.uploadCap)
			.catch(() => {})
			.then(drop);
	}

	/** Gives up what is sealed for the present attempt, if anything is. */
	private setAside(): Promise<unknown> {
		const sealed = this.sealed;
		const upload = this.upload;
		const attempt: Attempt | null = sealed && {
			sealed,
			upload,
			blobIds: upload ? upload.blobs.map((b) => b.blobId) : this.savedBlobIds,
			finished: this.completedAt !== null,
			published: this.published
		};
		this.sealed = null;
		this.upload = null;
		this.completedAt = null;
		this.published = false;
		this.savedBlobIds = [];
		if (this.s.sealedFor) this.set({ sealedFor: null });
		if (!attempt) return Promise.resolve();
		this.deps.cursor?.clear();
		void this.dropKept();
		return this.release(attempt);
	}

	private note(docId: string, patch: Partial<EarlierSend>) {
		this.set({ earlier: this.s.earlier.map((e) => (e.docId === docId ? { ...e, ...patch } : e)) });
	}
	/** Asks the chain whether an earlier send was recorded after all. */
	async checkEarlier(docId: string) {
		const a = this.given.get(docId);
		if (!a) return;
		this.note(docId, { chain: 'checking' });
		try {
			if (!this.deps.engine.onChain) throw new Error('no chain to ask');
			const there = await this.deps.engine.onChain(a.sealed);
			this.note(docId, { chain: there ? 'recorded' : 'absent' });
		} catch {
			this.note(docId, { chain: 'unread' });
		}
	}
	/** Deletes an earlier send's files from storage, when the person asks. */
	async deleteEarlier(docId: string) {
		const a = this.given.get(docId);
		if (!a) return;
		this.note(docId, { files: 'deleting' });
		try {
			await this.deleteBlobs(a);
			this.note(docId, { files: 'deleted' });
		} catch {
			this.note(docId, { files: 'failed' });
		}
	}

	/** Finish the send this browser kept: the encrypted data is uploaded from where the service left off. */
	async continueSaved() {
		const saved = this.saved;
		if (!saved) return;
		this.saved = null;
		this.fromSaved = true;
		this.sealed = saved.sealed;
		this.passphrase = saved.request.passphrase;
		this.upload = null;
		this.published = saved.published ?? saved.upload !== null;
		this.savedBlobIds = saved.upload?.blobs.map((b) => b.blobId) ?? [];
		const ctl = new AbortController();
		this.ctl = ctl;
		// busy from the first moment, with the kept choices on screen: nothing chosen now could be taken, so nothing is
		this.set({
			files: saved.request.files.map((f) => ({ name: f.name, size: f.size })),
			mode: saved.request.mode,
			people: saved.request.people,
			ttlDays: saved.request.ttlDays,
			downloadLimit: saved.request.downloadLimit,
			message: saved.request.message,
			passwordOn: saved.request.passphrase !== undefined,
			resumable: null,
			canResume: true,
			error: null,
			fileError: null,
			sealedFor: sealedForOf(saved.sealed, saved.request.mode, saved.request.people),
			phase: 'sending'
		});
		let upload: SendFlow['upload'] = null;
		if (saved.upload) {
			try {
				const st = await this.deps.gateway.uploadStatus(
					saved.upload.uploadId,
					saved.upload.uploadCap
				);
				if (st.state !== 'open') throw new Error('upload closed');
				upload = {
					uploadId: saved.upload.uploadId,
					uploadCap: saved.upload.uploadCap,
					expiresAt: st.expiresAt,
					blobs: saved.upload.blobs.map((b) => {
						const sb = st.blobs.find((x) => x.blobId === b.blobId);
						if (!sb) throw new Error('blob missing');
						return {
							blobId: b.blobId,
							role: b.role as 'body' | 'envelope' | 'roster',
							mode: sb.mode,
							partSize: sb.partSize,
							partCount: sb.partCount,
							partUrls: []
						};
					})
				};
			} catch {
				// the service no longer holds that upload: the saved data is uploaded afresh
				upload = null;
			}
		}
		if (ctl.signal.aborted) return;
		this.upload = upload;
		this.set({ phase: 'ready' });
		await this.send();
	}

	/** Throw away the send this browser kept, and what the service holds of it. */
	async discardSaved() {
		const saved = this.saved;
		this.saved = null;
		this.set({ resumable: null });
		await this.dropKept();
		if (saved) await this.releaseSaved(saved);
	}

	private releaseSaved(saved: ResumedSend): Promise<unknown> {
		return this.release({
			sealed: saved.sealed,
			upload: saved.upload,
			blobIds: saved.upload?.blobs.map((b) => b.blobId) ?? [],
			finished: false,
			published: saved.published ?? saved.upload !== null
		});
	}

	get canSend(): boolean {
		return canSend(this.s);
	}
	get disabledReason(): string | null {
		return disabledReason(this.s);
	}

	private choosable(): boolean {
		return this.s.phase === 'empty' || this.s.phase === 'ready' || this.s.phase === 'error';
	}

	addFiles(list: PickedFile[]) {
		if (list.length === 0) return;
		if (!this.choosable()) {
			this.set({ fileError: sendErrors.busy });
			return;
		}
		// names are held to the sealer's rule here, so the person hears which file and why while choosing; some systems
		// hand over a name with its accents taken apart, which is the same name put together
		const added = list.map((f) => ({ ...f, name: f.name.normalize('NFC') }));
		// a continued send lists files whose contents are gone: choosing again starts from nothing
		const kept = this.fromSaved && this.s.phase === 'error' ? [] : this.s.files;
		const seen = new Set(kept.map((f) => fileNameKey(f.name)));
		for (const f of added) {
			const taken = seen.has(fileNameKey(f.name));
			try {
				takeFileName(seen, f.name);
			} catch {
				const shown = showFileName(f.name).slice(0, 120);
				this.set({ fileError: taken ? sendErrors.sameName(shown) : sendErrors.badName(shown) });
				return;
			}
		}
		const files = [...kept, ...added];
		const total = files.reduce((n, f) => n + f.size, 0);
		const max = this.s.config?.maxBlobBytes ?? Number.POSITIVE_INFINITY;
		if (total > max) {
			this.set({ fileError: sendErrors.tooLarge(fmtGb(max)) });
			return;
		}
		this.revise();
		this.set({
			files,
			fileError: null,
			phase: files.length ? 'ready' : 'empty',
			error: this.s.phase === 'error' ? null : this.s.error
		});
	}
	removeFile(i: number) {
		if (!this.choosable() || !this.s.files[i]) return;
		const lost = this.fromSaved && this.s.phase === 'error';
		this.revise();
		if (lost) return;
		const files = this.s.files.filter((_, j) => j !== i);
		this.set({ files, fileError: null, phase: files.length ? 'ready' : 'empty' });
	}
	setMode(mode: 'link' | 'people') {
		if (!this.choosable() || mode === this.s.mode) return;
		this.revise();
		this.set({ mode });
	}
	addPerson(id: string) {
		const v = id.trim();
		if (!this.choosable() || !v || this.s.people.includes(v)) return;
		this.revise();
		this.set({ people: [...this.s.people, v] });
	}
	removePerson(id: string) {
		if (!this.choosable() || !this.s.people.includes(id)) return;
		this.revise();
		this.set({ people: this.s.people.filter((p) => p !== id) });
	}
	setTtl(days: number) {
		if (!this.choosable() || days === this.s.ttlDays) return;
		if (!this.s.config?.ttlDays.includes(days)) return;
		this.revise();
		this.set({ ttlDays: days });
	}
	setPassword(on: boolean) {
		if (!this.choosable() || on === this.s.passwordOn) return;
		this.revise();
		this.set({ passwordOn: on });
		this.passphrase = on ? generatePassphrase() : undefined;
	}
	setLimit(n: number | null) {
		if (!this.choosable() || n === this.s.downloadLimit) return;
		this.revise();
		this.set({ downloadLimit: n });
	}
	setMessage(m: string) {
		const message = m.slice(0, 2000);
		if (!this.choosable() || message === this.s.message) return;
		this.revise();
		this.set({ message });
	}

	/** Something is sealed for the present attempt. */
	get holdsSealed(): boolean {
		return this.sealed !== null;
	}
	/** The room what is sealed now was made for, when it was made for one. */
	get sealedRoom(): string | null {
		const room = this.sealed?.record?.roomId;
		return typeof room === 'string' ? room : null;
	}

	/**
	 * What is to be sent changed after an attempt failed. What that attempt sealed (and may have uploaded) was made for the
	 * earlier choices, so it is given up with the failure's message, and the next Send seals what is chosen now. Something
	 * outside this screen's own choices that goes into a send (the room, a card) calls it too.
	 */
	revise() {
		if (this.s.phase !== 'error') return;
		this.startOver({ phase: 'choose' });
	}

	/** Gives the attempt up and returns to choosing, or to a failure that only a new seal can get past. */
	private startOver(to: { phase: 'choose' } | { phase: 'error'; message: string }) {
		const lost = this.fromSaved;
		this.fromSaved = false;
		void this.setAside();
		const files = lost ? [] : this.s.files;
		this.set({
			files,
			fileError: lost ? sendErrors.chooseAgain : null,
			phase: to.phase === 'error' ? 'error' : files.length ? 'ready' : 'empty',
			error: to.phase === 'error' ? { kind: 'generic', message: to.message } : null,
			uploadedBytes: 0,
			totalBytes: 0,
			startedAtMs: null
		});
	}

	/** Start, or continue after an error from where it stopped. */
	async send() {
		if (!this.canSend) return;
		const ctl = new AbortController();
		this.ctl = ctl;
		// a cancel can come while any step is waiting: what that step then brings back is given up, never kept
		const stopped = () => ctl.signal.aborted;
		this.set({ phase: 'sending', error: null, startedAtMs: this.s.startedAtMs ?? Date.now() });
		try {
			await this.stored;
			if (stopped()) return;
			if (!this.sealed) {
				const store = this.deps.resume;
				const need = this.s.files.reduce((n, f) => n + f.size, 0) * 1.1 + 1024 * 1024;
				const keep = store ? await store.canHold(need).catch(() => false) : false;
				if (stopped()) return;
				this.set({ canResume: keep });
				const waiting = this.saved;
				if (keep && waiting) {
					// the new send takes the store's place: the one still on offer is given up, not just forgotten
					this.saved = null;
					this.set({ resumable: null });
					void this.releaseSaved(waiting);
				}
				const made = await this.deps.engine.seal(
					{
						files: this.s.files,
						mode: this.s.mode,
						people: this.s.people,
						...(this.passphrase ? { passphrase: this.passphrase } : {}),
						...(this.s.message ? { message: this.s.message } : {}),
						ttlDays: this.s.ttlDays,
						downloadLimit: this.s.downloadLimit
					},
					ctl.signal,
					// with room to keep it, the encrypted data is written to disk as it is made, never held whole
					keep && store ? store.spool() : memorySpool()
				);
				if (stopped()) return;
				this.sealed = made;
				this.published = false;
				this.set({ sealedFor: sealedForOf(made, this.s.mode, this.s.people) });
				if (keep && store) {
					// saved before the first byte is uploaded, so a closed page loses nothing already encrypted
					await this.keep((s) =>
						s.save({
							sealed: made,
							request: {
								mode: this.s.mode,
								ttlDays: this.s.ttlDays,
								downloadLimit: this.s.downloadLimit,
								message: this.s.message,
								...(this.passphrase ? { passphrase: this.passphrase } : {}),
								people: this.s.people,
								files: this.s.files.map((f) => ({ name: f.name, size: f.size }))
							}
						})
					).catch(() => this.set({ canResume: false }));
					if (stopped()) return;
				}
			}
			const sealed = this.sealed;
			const total = sealed.blobs.reduce((n, b) => n + b.size, 0);
			this.set({ totalBytes: total });
			if (!this.upload) {
				const fetchH = sealed.fetchVerifier ?? (await verifierOf(sealed.fetchToken));
				const delH = await verifierOf(sealed.deleteToken);
				const watchH = await verifierOf(sealed.watchToken);
				const kind = this.s.mode === 'link' ? 'link' : 'member';
				if (stopped()) return;
				// an anonymous upload pays with proof of work, where the service asks for it
				const opened = await startUpload(
					this.deps.gateway,
					{
						blobs: sealed.blobs.map((b) => ({
							role: b.role,
							size: b.size,
							ttlDays: this.s.ttlDays,
							...(b.role === 'body'
								? { downloadLimit: this.s.downloadLimit, watchVerifier: watchH }
								: {}),
							fetchVerifiers: [{ kind, id: kind === 'link' ? 'l' : 'm', h: fetchH }],
							deleteVerifier: delH
						}))
					},
					{ signal: ctl.signal }
				);
				if (stopped()) {
					void this.deps.gateway.abortUpload(opened.uploadId, opened.uploadCap).catch(() => {});
					return;
				}
				this.upload = opened;
				this.deps.cursor?.save({
					uploadId: opened.uploadId,
					uploadCap: opened.uploadCap
				});
				if (this.s.canResume)
					await this.keep((s) =>
						s.setUpload({
							uploadId: opened.uploadId,
							uploadCap: opened.uploadCap,
							blobs: opened.blobs.map((b) => ({ blobId: b.blobId, role: b.role }))
						})
					).catch(() => {});
				if (stopped()) return;
			}
			const up = this.upload;
			const doneBytes = new Map<string, number>();
			const uploadedParts: { blobId: string; parts: { partNumber: number; etag: string }[] }[] = [];
			for (let i = 0; i < sealed.blobs.length; i++) {
				const blob = up.blobs[i]!;
				const r = await uploadBlob(
					this.deps.gateway,
					up.uploadId,
					up.uploadCap,
					blob,
					// each part is read from the blob when it is about to be sent
					(n, size) => {
						const start = (n - 1) * blob.partSize;
						return (
							sealed.blobs[i] as { read: (a: number, b: number) => Promise<Uint8Array> }
						).read(start, start + size);
					},
					{
						size: (sealed.blobs[i] as { size: number }).size,
						signal: ctl.signal,
						sleep: this.deps.sleep,
						onProgress: (n) => {
							if (stopped()) return;
							doneBytes.set(blob.blobId, n);
							let sum = 0;
							for (const v of doneBytes.values()) sum += v;
							this.set({ uploadedBytes: sum });
						}
					}
				);
				if (stopped()) return;
				uploadedParts.push(r);
			}
			let complete = await this.deps.gateway.completeUpload(up.uploadId, up.uploadCap, {
				blobs: uploadedParts
			});
			// large blobs are checked on the service for a while: poll until every blob is ready
			for (
				let tries = 0;
				complete.blobs.some((b) => b.state === 'verifying') && tries < 600;
				tries++
			) {
				await this.deps.sleep(1_000);
				if (ctl.signal.aborted) throw ctl.signal.reason ?? new Error('cancelled');
				complete = await this.deps.gateway.completeUpload(up.uploadId, up.uploadCap, {
					blobs: uploadedParts
				});
			}
			if (stopped()) {
				// closed after the cancel had asked to stop it: the files are there, so they are deleted
				void this.deleteBlobs({
					sealed,
					upload: up,
					blobIds: up.blobs.map((b) => b.blobId),
					finished: true,
					published: false
				}).catch(() => {});
				return;
			}
			const expiresAt = Math.min(...complete.blobs.map((b) => b.expiresAt));
			this.completedAt = expiresAt;
			this.set({ phase: 'recording' });
			let recorded: Awaited<ReturnType<SendEngine['record']>>;
			const before = this.published;
			// nothing is published for people or a room that are not the ones on the screen
			if (this.s.sealedFor && this.asSealed && !this.asSealed())
				throw Object.assign(new Error('not as sealed'), {
					notRecorded: true,
					userMessage: sendErrors.notAsSealed
				});
			try {
				recorded = await this.deps.engine.record(sealed, ctl.signal, {
					blobIds: Object.fromEntries(up.blobs.map((b) => [b.role, b.blobId])),
					blobList: up.blobs.map((b) => ({ role: b.role, blobId: b.blobId })),
					uploadCap: up.uploadCap,
					recipients: [...this.s.people],
					publishing: async () => {
						if (stopped()) throw ctl.signal.reason;
						// the mark goes to disk first: a page closed from here on must know the send may be recorded
						if (this.s.canResume)
							try {
								await this.keep((s) => s.setPublished?.(true));
							} catch {
								throw Object.assign(new Error('not marked'), {
									notSent: true,
									userMessage: sendErrors.notMarked
								});
							}
						if (stopped()) throw ctl.signal.reason;
						this.published = true;
					}
				});
			} catch (e) {
				if (stopped()) return;
				const said = e as { notSent?: boolean; sealAgain?: boolean; userMessage?: string };
				if (said.notSent && this.published !== before) {
					this.published = before;
					if (this.s.canResume) await this.keep((s) => s.setPublished?.(before)).catch(() => {});
				}
				if (said.sealAgain) {
					this.startOver({ phase: 'error', message: said.userMessage ?? sendErrors.generic });
					return;
				}
				// where nothing was asked, the reason is the person's to act on and is said as it is
				throw Object.assign(new Error('not recorded'), {
					notRecorded: true,
					...(said.notSent && said.userMessage ? { userMessage: said.userMessage } : {})
				});
			}
			if (stopped()) return;
			this.published = false;
			this.deps.cursor?.clear();
			await this.dropKept();
			const sentTo = this.s.sealedFor?.people.map((p) => p.account) ?? [];
			this.set({
				sealedFor: null,
				phase: 'done',
				result: {
					sentTo,
					path: `/d/${sealed.docId}${sealed.fragment}`,
					...(this.passphrase ? { passphrase: this.passphrase } : {}),
					availableUntil: this.completedAt ?? expiresAt,
					recordedAt: recorded.recordedAt,
					deleteToken: toBase64Url(sealed.deleteToken),
					watchToken: toBase64Url(sealed.watchToken),
					bodyBlobId: up.blobs.find((b) => b.role === 'body')?.blobId ?? '',
					blobIds: up.blobs.map((b) => b.blobId)
				}
			});
		} catch (e) {
			if (ctl.signal.aborted) return;
			this.fail(e);
		}
	}

	private fail(e: unknown) {
		let kind: ErrorKind = 'generic';
		if ((e as { notRecorded?: boolean }).notRecorded) kind = 'notRecorded';
		else if (e instanceof GatewayError) {
			if (e.code === 'TOO_LARGE') kind = 'tooLarge';
			else if (e.status === 429) kind = 'tooMany';
			else if (e.status === 0 || e.status >= 500) kind = 'unreachable';
		} else if (e instanceof TypeError) kind = 'unreachable';
		const pct = this.s.totalBytes
			? Math.round((this.s.uploadedBytes / this.s.totalBytes) * 100)
			: 0;
		// errors that carry a sentence meant for the person (a refusal at the signer's terminal, a version the chain disagrees
		// with) say it themselves; every other failure gets one of the page's own
		const said = (e as { userMessage?: unknown }).userMessage;
		const message =
			typeof said === 'string' && said
				? said
				: kind === 'tooLarge'
					? sendErrors.tooLarge(fmtGb(this.s.config?.maxBlobBytes ?? 0))
					: kind === 'unreachable'
						? this.s.uploadedBytes > 0
							? sendErrors.paused(pct)
							: sendErrors.unreachable
						: kind === 'tooMany'
							? sendErrors.tooMany
							: kind === 'notRecorded'
								? sendErrors.notRecorded
								: sendErrors.generic;
		this.set({ phase: 'error', error: { kind, message } });
	}

	/** Stop an upload in progress and remove what was uploaded. */
	async cancel() {
		this.ctl?.abort(new Error('cancelled'));
		const lost = this.fromSaved;
		this.fromSaved = false;
		this.deps.cursor?.clear();
		// the service is told first and without waiting: an upload part still in flight must not outlive the cancel
		const given = this.setAside();
		this.set({
			...(lost ? { files: [], fileError: sendErrors.chooseAgain } : {}),
			phase: !lost && this.s.files.length ? 'ready' : 'empty',
			uploadedBytes: 0,
			totalBytes: 0,
			startedAtMs: null,
			error: null
		});
		await this.dropKept();
		await given;
	}

	reset() {
		this.fromSaved = false;
		this.sealed = null;
		this.upload = null;
		this.passphrase = undefined;
		this.completedAt = null;
		this.published = false;
		this.savedBlobIds = [];
		this.set({
			phase: 'empty',
			files: [],
			people: [],
			passwordOn: false,
			downloadLimit: null,
			message: '',
			uploadedBytes: 0,
			totalBytes: 0,
			startedAtMs: null,
			error: null,
			fileError: null,
			result: null,
			sealedFor: null
		});
	}

	/** Seconds left at the current rate, or null while it is too early to say. */
	secondsLeft(): number | null {
		const { uploadedBytes, totalBytes, startedAtMs } = this.s;
		if (!startedAtMs || uploadedBytes <= 0) return null;
		const elapsed = (Date.now() - startedAtMs) / 1000;
		if (elapsed < 1) return null;
		return ((totalBytes - uploadedBytes) / uploadedBytes) * elapsed;
	}
}
