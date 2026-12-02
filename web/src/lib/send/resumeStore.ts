// What survives a closed tab: the sealed send (the encrypted blobs and the secrets that make the link) is kept in the
// browser's own storage (OPFS, or IndexedDB where OPFS cannot write) until the upload is complete or the sender discards
// it, so closing the page, a crash or a dead battery costs nothing already encrypted. It lives on the sender's own
// device only and is deleted on success, on cancel and when it is discarded.
//
// Storage is a plain key/blob store (`KV`), so the same logic runs over OPFS, IndexedDB and memory.
import { fromBase64Url, toBase64Url } from '@liro/gateway-client';
import type { SealedTransfer } from './engine.ts';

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
	savedAt: number;
}

export interface ResumeStore {
	/** Whether this browser can keep `bytes` until the upload ends (and, best effort, asks it not to evict them). */
	canHold(bytes: number): Promise<boolean>;
	save(s: { sealed: SealedTransfer; request: SavedRequest }): Promise<void>;
	setUpload(u: SavedUpload): Promise<void>;
	load(): Promise<ResumedSend | null>;
	clear(): Promise<void>;
}

interface Meta {
	version: 1;
	savedAt: number;
	docId: string;
	fragment: string;
	fetchToken: string;
	deleteToken: string;
	blobs: Array<{ role: 'body' | 'envelope' | 'roster'; size: number }>;
	request: SavedRequest;
	upload: SavedUpload | null;
}
const META = 'send.json';
const blobKey = (i: number) => `blob.${i}`;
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
		async save({ sealed, request }) {
			await wipe();
			// blobs first, then the record: a record on disk always has its blobs
			for (let i = 0; i < sealed.blobs.length; i++)
				await kv.put(blobKey(i), (sealed.blobs[i] as { bytes: Uint8Array }).bytes);
			await writeMeta({
				version: 1,
				savedAt: now(),
				docId: sealed.docId,
				fragment: sealed.fragment,
				fetchToken: toBase64Url(sealed.fetchToken),
				deleteToken: toBase64Url(sealed.deleteToken),
				blobs: sealed.blobs.map((b) => ({ role: b.role, size: b.bytes.length })),
				request,
				upload: null
			});
		},
		async setUpload(u) {
			const m = await readMeta();
			if (m) await writeMeta({ ...m, upload: u });
		},
		async load() {
			const m = await readMeta();
			if (!m) return null;
			const blobs: SealedTransfer['blobs'] = [];
			for (let i = 0; i < m.blobs.length; i++) {
				const spec = m.blobs[i] as Meta['blobs'][number];
				const bytes = await kv.get(blobKey(i));
				// a record whose blobs are not all there, or the wrong size, is not resumable: never upload a guess
				if (!bytes || bytes.length !== spec.size) {
					await wipe();
					return null;
				}
				blobs.push({ role: spec.role, bytes });
			}
			return {
				sealed: {
					blobs,
					fetchToken: fromBase64Url(m.fetchToken),
					deleteToken: fromBase64Url(m.deleteToken),
					docId: m.docId,
					fragment: m.fragment
				},
				request: m.request,
				upload: m.upload,
				savedAt: m.savedAt
			};
		},
		clear: wipe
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
