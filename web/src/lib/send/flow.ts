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
	} | null;
	/** False when this browser cannot keep the send safe if the page closes: the page then asks to keep it open. */
	canResume: boolean;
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
		canResume: true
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
					bytes: saved.sealed.blobs.reduce((n, b) => n + b.size, 0)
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

	/** Finish the send this browser kept: the encrypted data is uploaded from where the service left off. */
	async continueSaved() {
		const saved = this.saved;
		if (!saved) return;
		this.saved = null;
		this.fromSaved = true;
		this.sealed = saved.sealed;
		this.passphrase = saved.request.passphrase;
		this.upload = null;
		if (saved.upload) {
			try {
				const st = await this.deps.gateway.uploadStatus(
					saved.upload.uploadId,
					saved.upload.uploadCap
				);
				if (st.state !== 'open') throw new Error('upload closed');
				this.upload = {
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
				this.upload = null;
			}
		}
		this.set({
			files: saved.request.files.map((f) => ({ name: f.name, size: f.size })),
			mode: saved.request.mode,
			people: saved.request.people,
			ttlDays: saved.request.ttlDays,
			downloadLimit: saved.request.downloadLimit,
			message: saved.request.message,
			passwordOn: saved.request.passphrase !== undefined,
			resumable: null,
			phase: 'ready'
		});
		await this.send();
	}

	/** Throw away the send this browser kept, and what the service holds of it. */
	async discardSaved() {
		const saved = this.saved;
		this.saved = null;
		this.set({ resumable: null });
		await this.deps.resume?.clear().catch(() => {});
		if (saved?.upload)
			await this.deps.gateway
				.abortUpload(saved.upload.uploadId, saved.upload.uploadCap)
				.catch(() => {});
	}

	get canSend(): boolean {
		return canSend(this.s);
	}
	get disabledReason(): string | null {
		return disabledReason(this.s);
	}

	addFiles(list: PickedFile[]) {
		if (this.s.phase !== 'empty' && this.s.phase !== 'ready' && this.s.phase !== 'error') return;
		if (list.length === 0) return;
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
		if (!this.s.files[i]) return;
		const lost = this.fromSaved && this.s.phase === 'error';
		this.revise();
		if (lost) return;
		const files = this.s.files.filter((_, j) => j !== i);
		this.set({ files, fileError: null, phase: files.length ? 'ready' : 'empty' });
	}
	setMode(mode: 'link' | 'people') {
		if (mode === this.s.mode) return;
		this.revise();
		this.set({ mode });
	}
	addPerson(id: string) {
		const v = id.trim();
		if (!v || this.s.people.includes(v)) return;
		this.revise();
		this.set({ people: [...this.s.people, v] });
	}
	removePerson(id: string) {
		if (!this.s.people.includes(id)) return;
		this.revise();
		this.set({ people: this.s.people.filter((p) => p !== id) });
	}
	setTtl(days: number) {
		if (days === this.s.ttlDays || !this.s.config?.ttlDays.includes(days)) return;
		this.revise();
		this.set({ ttlDays: days });
	}
	setPassword(on: boolean) {
		if (on === this.s.passwordOn) return;
		this.revise();
		this.set({ passwordOn: on });
		this.passphrase = on ? generatePassphrase() : undefined;
	}
	setLimit(n: number | null) {
		if (n === this.s.downloadLimit) return;
		this.revise();
		this.set({ downloadLimit: n });
	}
	setMessage(m: string) {
		const message = m.slice(0, 2000);
		if (message === this.s.message) return;
		this.revise();
		this.set({ message });
	}

	/**
	 * What is to be sent changed after an attempt failed. What that attempt sealed (and may have uploaded) was made for the
	 * earlier choices, so it is dropped with the failure's message, and the next Send seals what is chosen now. Something
	 * outside this screen's own choices that goes into a send (the room) calls it too.
	 */
	revise() {
		if (this.s.phase !== 'error') return;
		const sealed = this.sealed;
		const up = this.upload;
		this.sealed = null;
		this.upload = null;
		if (sealed) {
			this.deps.cursor?.clear();
			void this.deps.resume?.clear().catch(() => {});
		}
		// an unfinished upload is withdrawn; a finished one may already be recorded, so it is left to expire
		if (up && this.completedAt === null)
			void this.deps.gateway.abortUpload(up.uploadId, up.uploadCap).catch(() => {});
		this.completedAt = null;
		const lost = this.fromSaved;
		this.fromSaved = false;
		const files = lost ? [] : this.s.files;
		this.set({
			files,
			...(lost ? { fileError: sendErrors.chooseAgain } : {}),
			phase: files.length ? 'ready' : 'empty',
			error: null,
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
		this.set({ phase: 'sending', error: null, startedAtMs: this.s.startedAtMs ?? Date.now() });
		try {
			if (!this.sealed) {
				const store = this.deps.resume;
				const need = this.s.files.reduce((n, f) => n + f.size, 0) * 1.1 + 1024 * 1024;
				const keep = store ? await store.canHold(need).catch(() => false) : false;
				this.set({ canResume: keep });
				this.sealed = await this.deps.engine.seal(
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
				if (keep && store) {
					// saved before the first byte is uploaded, so a closed page loses nothing already encrypted
					await store
						.save({
							sealed: this.sealed,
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
						.catch(() => this.set({ canResume: false }));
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
				this.upload = await this.deps.gateway.initUpload({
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
				});
				this.deps.cursor?.save({
					uploadId: this.upload.uploadId,
					uploadCap: this.upload.uploadCap
				});
				if (this.s.canResume)
					await this.deps.resume
						?.setUpload({
							uploadId: this.upload.uploadId,
							uploadCap: this.upload.uploadCap,
							blobs: this.upload.blobs.map((b) => ({ blobId: b.blobId, role: b.role }))
						})
						.catch(() => {});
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
							doneBytes.set(blob.blobId, n);
							let sum = 0;
							for (const v of doneBytes.values()) sum += v;
							this.set({ uploadedBytes: sum });
						}
					}
				);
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
			const expiresAt = Math.min(...complete.blobs.map((b) => b.expiresAt));
			this.completedAt = expiresAt;
			this.set({ phase: 'recording' });
			let recorded: Awaited<ReturnType<SendEngine['record']>>;
			try {
				recorded = await this.deps.engine.record(sealed, ctl.signal, {
					blobIds: Object.fromEntries(up.blobs.map((b) => [b.role, b.blobId])),
					blobList: up.blobs.map((b) => ({ role: b.role, blobId: b.blobId })),
					uploadCap: up.uploadCap
				});
			} catch (e) {
				if (ctl.signal.aborted) throw e;
				throw Object.assign(new Error('not recorded'), { notRecorded: true });
			}
			this.deps.cursor?.clear();
			await this.deps.resume?.clear().catch(() => {});
			this.set({
				phase: 'done',
				result: {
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
		const up = this.upload;
		this.upload = null;
		this.sealed = null;
		this.completedAt = null;
		const lost = this.fromSaved;
		this.fromSaved = false;
		this.deps.cursor?.clear();
		this.set({
			...(lost ? { files: [], fileError: sendErrors.chooseAgain } : {}),
			phase: !lost && this.s.files.length ? 'ready' : 'empty',
			uploadedBytes: 0,
			totalBytes: 0,
			startedAtMs: null,
			error: null
		});
		// the service is told first and without waiting: an upload part still in flight must not outlive the cancel
		const aborted = up
			? this.deps.gateway.abortUpload(up.uploadId, up.uploadCap).catch(() => {})
			: undefined;
		await this.deps.resume?.clear().catch(() => {});
		await aborted;
	}

	reset() {
		this.fromSaved = false;
		this.sealed = null;
		this.upload = null;
		this.passphrase = undefined;
		this.completedAt = null;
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
			result: null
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
