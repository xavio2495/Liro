// Contract logs never change once written (the chain has instant finality), and the public gateway keeps only about
// 39 days of them. So the page keeps what it has read: in IndexedDB when it can, and scans only what is new.
// The cache is a convenience, not a source of truth: "reload from chain" bypasses it, the Verify tab never uses it,
// and everything the page displays about a contract is shown only after the contract's code hash was checked.
import type { Hex, RoomEvent } from './model.ts';

const VERSION = 1;

export interface CachedLogs {
	version: number;
	/** First and last block the cached events cover, inclusive (decimal strings). */
	fromBlock: string;
	toBlock: string;
	events: StoredEvent[];
}

/** An event with every bigint written as a decimal string, so it survives JSON and structured clone. */
export type StoredEvent = Record<string, string | number>;

export interface LogCache {
	get(key: string): Promise<CachedLogs | null>;
	put(key: string, value: CachedLogs): Promise<void>;
	clear(key: string): Promise<void>;
}

const BIGINT_FIELDS = new Set(['blockNumber', 'epoch', 'expiry', 'timestamp']);

export function serializeEvents(events: readonly RoomEvent[]): StoredEvent[] {
	return events.map((e) => {
		const out: StoredEvent = {};
		for (const [k, v] of Object.entries(e)) {
			if (v === undefined) continue;
			out[k] = typeof v === 'bigint' ? v.toString() : (v as string | number);
		}
		return out;
	});
}

/** Rebuilds events from storage, refusing anything that does not look like one (a damaged cache is a miss). */
export function deserializeEvents(stored: readonly StoredEvent[]): RoomEvent[] | null {
	const kinds = new Set(['DocumentRegistered', 'GrantIssued', 'Accessed', 'Revoked']);
	const out: RoomEvent[] = [];
	for (const s of stored) {
		if (typeof s !== 'object' || s === null || !kinds.has(String(s.kind))) return null;
		const e: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(s)) {
			if (BIGINT_FIELDS.has(k)) {
				if (typeof v !== 'string' || !/^\d+$/.test(v)) return null;
				e[k] = BigInt(v);
			} else e[k] = v;
		}
		if (
			typeof e.docId !== 'string' ||
			typeof e.txHash !== 'string' ||
			typeof e.logIndex !== 'number' ||
			typeof e.blockNumber !== 'bigint'
		) {
			return null;
		}
		out.push(e as unknown as RoomEvent);
	}
	return out;
}

export const cacheKey = (evmChainId: number, contract: Hex) =>
	`${evmChainId}:${contract.toLowerCase()}`;

export function memoryCache(): LogCache {
	const m = new Map<string, CachedLogs>();
	return {
		get: async (k) => structuredClone(m.get(k) ?? null),
		put: async (k, v) => void m.set(k, structuredClone(v)),
		clear: async (k) => void m.delete(k)
	};
}

/** IndexedDB, or null where it does not exist (server render, private modes). Every failure is a miss, never an error. */
export function indexedDbCache(): LogCache | null {
	if (typeof indexedDB === 'undefined') return null;
	const open = () =>
		new Promise<IDBDatabase>((resolve, reject) => {
			const req = indexedDB.open('liro-room-logs', 1);
			req.onupgradeneeded = () => req.result.createObjectStore('logs');
			req.onsuccess = () => resolve(req.result);
			req.onerror = () => reject(req.error);
		});
	const run = async <T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>) => {
		const db = await open();
		try {
			return await new Promise<T>((resolve, reject) => {
				const req = f(db.transaction('logs', mode).objectStore('logs'));
				req.onsuccess = () => resolve(req.result);
				req.onerror = () => reject(req.error);
			});
		} finally {
			db.close();
		}
	};
	return {
		get: async (k) => {
			try {
				const v = (await run('readonly', (s) => s.get(k))) as CachedLogs | undefined;
				return v && v.version === VERSION ? v : null;
			} catch {
				return null;
			}
		},
		put: async (k, v) => {
			try {
				await run('readwrite', (s) => s.put(v, k));
			} catch {
				/* storage unavailable or full: the page works without it */
			}
		},
		clear: async (k) => {
			try {
				await run('readwrite', (s) => s.delete(k));
			} catch {
				/* nothing to clear */
			}
		}
	};
}

export { VERSION as CACHE_VERSION };
