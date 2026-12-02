// What the vault keeps on this device: the passkey's id, the salt, the wrapped blob, and a small public record (nothing in it
// is secret, so the vault can say "enrolled until …" without asking for the passkey). One slot: one vault per origin.
export interface VaultRecord {
	credentialId: Uint8Array;
	salt: Uint8Array;
	/** absent until enrolment finishes: a passkey with no blob is a vault that is not enrolled yet */
	blob?: { iv: Uint8Array; ciphertext: Uint8Array };
	meta?: {
		account: string;
		vaultOrigin: string;
		/** unix seconds: when the vault deletes what it holds */
		expiresAt: bigint;
		createdAt: bigint;
		cardHash: Uint8Array;
		fingerprint: string;
	};
}

export interface VaultStore {
	load(): Promise<VaultRecord | null>;
	save(r: VaultRecord): Promise<void>;
	clear(): Promise<void>;
}

export function memoryStore(): VaultStore {
	let slot: VaultRecord | null = null;
	return {
		load: async () => (slot ? structuredClone(slot) : null),
		save: async (r) => {
			slot = structuredClone(r);
		},
		clear: async () => {
			slot = null;
		}
	};
}

const DB = 'liro-vault';
const STORE = 'slot';
const KEY = 'vault';

/** IndexedDB on this origin. The record holds only the wrapped blob and public data, never a key. */
export function indexedDbStore(): VaultStore {
	const open = () =>
		new Promise<IDBDatabase>((resolve, reject) => {
			const req = indexedDB.open(DB, 1);
			req.onupgradeneeded = () => req.result.createObjectStore(STORE);
			req.onsuccess = () => resolve(req.result);
			req.onerror = () => reject(req.error);
		});
	const run = async <T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>) => {
		const db = await open();
		try {
			return await new Promise<T>((resolve, reject) => {
				const req = f(db.transaction(STORE, mode).objectStore(STORE));
				req.onsuccess = () => resolve(req.result);
				req.onerror = () => reject(req.error);
			});
		} finally {
			db.close();
		}
	};
	return {
		load: async () =>
			((await run('readonly', (s) => s.get(KEY))) as VaultRecord | undefined) ?? null,
		save: async (r) => void (await run('readwrite', (s) => s.put(r, KEY))),
		clear: async () => void (await run('readwrite', (s) => s.delete(KEY)))
	};
}
