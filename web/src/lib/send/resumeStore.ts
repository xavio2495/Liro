// What survives a closed tab: the sealed send (the encrypted blobs and the secrets that make the link) is kept in the
// browser's own storage (OPFS, or IndexedDB where OPFS cannot write) until the upload is complete or the sender discards
// it, so closing the page, a crash or a dead battery costs nothing already encrypted. It lives on the sender's own
// device only and is deleted on success, on cancel and when it is discarded.
//
// Storage is a plain key/blob store (`KV`), so the same logic runs over OPFS, IndexedDB and memory.
import { fromBase64Url, toBase64Url } from '@liro/gateway-client';
import type { BlobSpool, SealedBlob, SealedTransfer } from './engine.ts';

export interface KV {
	put(key: string, bytes: Uint8Array): Promise<void>;
	get(key: string): Promise<Uint8Array | null>;
	delete(key: string): Promise<void>;
	keys(): Promise<string[]>;
}

export function memoryKV(): KV {
	const m = new Map<string, Uint8Array>();
	return {
		put: async (k, b) => void m.set(k, b.slice()),
		get: async (k) => m.get(k)?.slice() ?? null,
		delete: async (k) => void m.delete(k),
		keys: async () => [...m.keys()]
	};
}

// ---- OPFS ---------------------------------------------------------------------------------------------------------
/** The slice of FileSystemDirectoryHandle this uses (also what a test double implements). */
export interface DirHandle {
	getFileHandle(
		name: string,
		o?: { create?: boolean }
	): Promise<{
		createWritable(): Promise<{ write(b: Uint8Array): Promise<void>; close(): Promise<void> }>;
		getFile(): Promise<{ arrayBuffer(): Promise<ArrayBuffer> }>;
	}>;
	removeEntry(name: string): Promise<void>;
	keys(): AsyncIterable<string>;
}

export function opfsKV(dir: DirHandle): KV {
	return {
		async put(key, bytes) {
			const w = await (await dir.getFileHandle(key, { create: true })).createWritable();
			await w.write(bytes);
			await w.close();
		},
		async get(key) {
			try {
				const f = await (await dir.getFileHandle(key)).getFile();
				return new Uint8Array(await f.arrayBuffer());
			} catch {
				return null;
			}
		},
		async delete(key) {
			try {
				await dir.removeEntry(key);
			} catch {
				/* already gone */
			}
		},
		async keys() {
			const out: string[] = [];
			for await (const k of dir.keys()) out.push(k);
			return out;
		}
	};
}

// ---- IndexedDB ----------------------------------------------------------------------------------------------------
export interface IdbRequest<T> {
	result: T;
	error: unknown;
	onsuccess: (() => void) | null;
	onerror: (() => void) | null;
}
export interface IdbStore {
	put(v: unknown, k: string): IdbRequest<unknown>;
	get(k: string): IdbRequest<unknown>;
	delete(k: string): IdbRequest<unknown>;
	getAllKeys(): IdbRequest<string[]>;
}
export interface IdbFactoryLike {
	open(name: string): {
		result: {
			createObjectStore(n: string): unknown;
			transaction(n: string, m: 'readwrite' | 'readonly'): { objectStore(n: string): IdbStore };
		};
		error: unknown;
		onupgradeneeded: (() => void) | null;
		onsuccess: (() => void) | null;
		onerror: (() => void) | null;
	};
}

export function idbKV(factory: IdbFactoryLike, name = 'liro-send'): KV {
	const STORE = 'blobs';
	let dbp: Promise<ReturnType<IdbFactoryLike['open']>['result']> | null = null;
	const db = () =>
		(dbp ??= new Promise((resolve, reject) => {
			const req = factory.open(name);
			req.onupgradeneeded = () => void req.result.createObjectStore(STORE);
			req.onsuccess = () => resolve(req.result);
			req.onerror = () => reject(req.error);
		}));
	const run = async <T>(
		mode: 'readwrite' | 'readonly',
		f: (s: IdbStore) => IdbRequest<T>
	): Promise<T> => {
		const store = (await db()).transaction(STORE, mode).objectStore(STORE);
		return new Promise<T>((resolve, reject) => {
			const r = f(store);
			r.onsuccess = () => resolve(r.result);
			r.onerror = () => reject(r.error);
		});
	};
	return {
		put: async (k, b) => void (await run('readwrite', (s) => s.put(b.slice(), k))),
		get: async (k) => {
			const v = (await run('readonly', (s) => s.get(k))) as Uint8Array | undefined;
			return v ? new Uint8Array(v) : null;
		},
		delete: async (k) => void (await run('readwrite', (s) => s.delete(k))),
		keys: async () => run('readonly', (s) => s.getAllKeys())
	};
}

// ---- the resume store ---------------------------------------------------------------------------------------------
export interface SavedRequest {
	mode: 'link' | 'people';
	ttlDays: number;
	downloadLimit: number | null;
	message: string;
	passphrase?: string;
	people: string[];
	files: Array<{ name: string; size: number }>;
}
export interface SavedUpload {
	uploadId: string;
	uploadCap: string;
	/** In the order the blobs were sent to the service. */
	blobs: Array<{ blobId: string; role: string }>;
}
export interface ResumedSend {
	sealed: SealedTransfer;
	request: SavedRequest;
	upload: SavedUpload | null;
	/** Someone may have been asked to publish it, so it may be recorded. */
	published?: boolean;
	savedAt: number;
}

export interface ResumeStore {
	/** Whether this browser can keep `bytes` until the upload ends (and, best effort, asks it not to evict them). */
	canHold(bytes: number): Promise<boolean>;
	/** Starts a new send: clears the earlier one and returns a spool whose blobs are written to this store as they are made. */
	spool(): BlobSpool;
	save(s: { sealed: SealedTransfer; request: SavedRequest }): Promise<void>;
	setUpload(u: SavedUpload): Promise<void>;
	setPublished?(published: boolean): Promise<void>;
	load(): Promise<ResumedSend | null>;
	clear(): Promise<void>;
}

interface Meta {
	version: 1;
	savedAt: number;
	docId: string;
	fragment: string;
	fetchToken: string;
	fetchVerifier?: string;
	deleteToken: string;
	watchToken?: string;
	record?: Record<string, string | number>;
	blobs: Array<{ role: SealedBlob['role']; size: number; pieces: number[] }>;
	request: SavedRequest;
	upload: SavedUpload | null;
	/** Absent in a send kept before this was noted. */
	published?: boolean;
}
const META = 'send.json';
const pieceKey = (blob: number, piece: number) => `blob.${blob}.${piece}`;
const COPY_PIECE = 1 << 20;
const te = new TextEncoder();
const td = new TextDecoder();

export interface ResumeStoreOptions {
	now?: () => number;
	/** `navigator.storage.estimate()`; absent means the browser cannot tell, which counts as "cannot hold". */
	estimate?: () => Promise<{ usage?: number; quota?: number }>;
	persist?: () => Promise<boolean>;
	/** Space kept free for the browser and the page itself. */
	headroomBytes?: number;
}

export function kvResumeStore(kv: KV, o: ResumeStoreOptions = {}): ResumeStore {
	const now = o.now ?? (() => Date.now());
	const headroom = o.headroomBytes ?? 64 * 1024 * 1024;
	// the pieces of every blob this store's spool has written, so `save` can record them without copying
	const written = new WeakMap<SealedBlob, number[]>();
	const readMeta = async (): Promise<Meta | null> => {
		const b = await kv.get(META);
		if (!b) return null;
		try {
			const m = JSON.parse(td.decode(b)) as Meta;
			return m.version === 1 ? m : null;
		} catch {
			return null;
		}
	};
	const writeMeta = (m: Meta) => kv.put(META, te.encode(JSON.stringify(m)));
	const wipe = async () => {
		for (const k of await kv.keys()) await kv.delete(k);
	};
	/** A blob stored as pieces: a range read fetches only the pieces it touches. */
	const storedBlob = (
		role: SealedBlob['role'],
		index: number,
		pieces: readonly number[]
	): SealedBlob => {
		const size = pieces.reduce((n, p) => n + p, 0);
		const blob: SealedBlob = {
			role,
			size,
			stored: true,
			async read(start, end) {
				const out = new Uint8Array(Math.max(0, Math.min(end, size) - start));
				let offset = 0;
				for (let k = 0; k < pieces.length && offset < end; k++) {
					const len = pieces[k] as number;
					if (offset + len > start) {
						const bytes = await kv.get(pieceKey(index, k));
						if (!bytes || bytes.length !== len) throw new Error('a saved piece is missing');
						const from = Math.max(0, start - offset);
						const to = Math.min(len, end - offset);
						out.set(bytes.subarray(from, to), offset + from - start);
					}
					offset += len;
				}
				return out;
			}
		};
		written.set(blob, pieces.slice());
		return blob;
	};
	let started: Promise<void> | null = null;
	return {
		async canHold(bytes) {
			if (!o.estimate) return false;
			try {
				void o.persist?.().catch(() => {});
				const { usage = 0, quota = 0 } = await o.estimate();
				return quota - usage >= bytes + headroom;
			} catch {
				return false;
			}
		},
		spool() {
			// the earlier send is cleared before the first piece of this one is written
			started = wipe();
			let next = 0;
			return {
				create(role) {
					const index = next++;
					const pieces: number[] = [];
					return {
						async append(p) {
							await started;
							await kv.put(pieceKey(index, pieces.length), p);
							pieces.push(p.length);
						},
						finish: () => storedBlob(role, index, pieces)
					};
				}
			};
		},
		async save({ sealed, request }) {
			await started;
			const blobs: Meta['blobs'] = [];
			for (let i = 0; i < sealed.blobs.length; i++) {
				const b = sealed.blobs[i] as SealedBlob;
				let pieces = written.get(b);
				if (!pieces) {
					// a blob that was made elsewhere (in memory): copy it in pieces
					pieces = [];
					for (let off = 0, k = 0; off < b.size; off += COPY_PIECE, k++) {
						const part = await b.read(off, Math.min(b.size, off + COPY_PIECE));
						await kv.put(pieceKey(i, k), part);
						pieces.push(part.length);
					}
				}
				blobs.push({ role: b.role, size: b.size, pieces });
			}
			// the record goes last: a record on disk always has its pieces
			await writeMeta({
				version: 1,
				savedAt: now(),
				docId: sealed.docId,
				fragment: sealed.fragment,
				fetchToken: toBase64Url(sealed.fetchToken),
				...(sealed.fetchVerifier ? { fetchVerifier: sealed.fetchVerifier } : {}),
				deleteToken: toBase64Url(sealed.deleteToken),
				watchToken: toBase64Url(sealed.watchToken),
				...(sealed.record ? { record: sealed.record } : {}),
				blobs,
				request,
				upload: null,
				published: false
			});
		},
		async setUpload(u) {
			const m = await readMeta();
			if (m) await writeMeta({ ...m, upload: u });
		},
		async setPublished(published) {
			const m = await readMeta();
			if (m) await writeMeta({ ...m, published });
		},
		async load() {
			const m = await readMeta();
			if (!m) {
				// pieces with no record are what an interrupted clean-up leaves behind: nothing can resume them, so free the space
				if ((await kv.keys()).length > 0) await wipe();
				return null;
			}
			const have = new Set(await kv.keys());
			const blobs: SealedBlob[] = [];
			for (let i = 0; i < m.blobs.length; i++) {
				const spec = m.blobs[i] as Meta['blobs'][number];
				const total = spec.pieces.reduce((n, p) => n + p, 0);
				// a record whose pieces are not all there is not resumable: never upload a guess
				if (total !== spec.size || spec.pieces.some((_, k) => !have.has(pieceKey(i, k)))) {
					await wipe();
					return null;
				}
				blobs.push(storedBlob(spec.role, i, spec.pieces));
			}
			return {
				sealed: {
					blobs,
					fetchToken: fromBase64Url(m.fetchToken),
					...(m.fetchVerifier ? { fetchVerifier: m.fetchVerifier } : {}),
					deleteToken: fromBase64Url(m.deleteToken),
					watchToken: m.watchToken ? fromBase64Url(m.watchToken) : new Uint8Array(32),
					...(m.record ? { record: m.record } : {}),
					docId: m.docId,
					fragment: m.fragment
				},
				request: m.request,
				upload: m.upload,
				// an older record did not say: with an upload begun, it may have gone further
				published: m.published ?? m.upload !== null,
				savedAt: m.savedAt
			};
		},
		async clear() {
			started = null;
			// the record goes first: an interrupted clean-up must never leave a record that points at missing pieces
			await kv.delete(META);
			await wipe();
		}
	};
}

/** The browser's best store, or null when it has none (the send then simply cannot resume after the page closes). */
export async function browserResumeStore(): Promise<ResumeStore | null> {
	const nav = typeof navigator === 'undefined' ? undefined : navigator;
	const storage = nav?.storage;
	if (!storage) return null;
	const opts: ResumeStoreOptions = {
		estimate: () => storage.estimate(),
		persist: () => storage.persist()
	};
	try {
		if (typeof storage.getDirectory === 'function') {
			const root = await storage.getDirectory();
			const dir = await root.getDirectoryHandle('liro-send', { create: true });
			// Safari before 17 has OPFS without createWritable on the main thread: probe once
			const probe = await dir.getFileHandle('.probe', { create: true });
			if (typeof (probe as { createWritable?: unknown }).createWritable === 'function') {
				await dir.removeEntry('.probe').catch(() => {});
				return kvResumeStore(opfsKV(dir as unknown as DirHandle), opts);
			}
		}
	} catch {
		/* fall through to IndexedDB */
	}
	if (typeof indexedDB !== 'undefined')
		return kvResumeStore(idbKV(indexedDB as unknown as IdbFactoryLike), opts);
	return null;
}
