// Where decrypted files are written while they are checked: OPFS in a browser that has it (so a 50 GB download never sits in
// memory), memory otherwise. Everything written is PROVISIONAL until the whole document verifies; on any failure `abort`
// deletes it. A finished file is handed out as a `Blob` that the browser reads from disk.

export interface OutFile {
	write(piece: Uint8Array): Promise<void>;
	/** Closes the file and returns it for saving. */
	close(): Promise<Blob>;
	/** Removes what was written. */
	abort(): Promise<void>;
}
export interface OutStore {
	create(name: string): Promise<OutFile>;
}

export function memoryOutStore(): OutStore {
	return {
		async create() {
			const parts: Uint8Array[] = [];
			return {
				async write(p) {
					parts.push(p.slice());
				},
				async close() {
					return new Blob(parts as BlobPart[]);
				},
				async abort() {
					parts.length = 0;
				}
			};
		}
	};
}

/** The slice of an OPFS directory this uses (also what a test double implements). */
export interface OutDir {
	getFileHandle(
		name: string,
		o?: { create?: boolean }
	): Promise<{
		createWritable(): Promise<{ write(b: Uint8Array): Promise<void>; close(): Promise<void> }>;
		getFile(): Promise<Blob>;
	}>;
	removeEntry(name: string): Promise<void>;
}

/** One temporary OPFS file per output, named at random, removed on abort and by `purgeStale` on a later visit. */
export function opfsOutStore(dir: OutDir): OutStore {
	return {
		async create() {
			const name = `dl-${crypto.randomUUID()}.part`;
			const handle = await dir.getFileHandle(name, { create: true });
			const w = await handle.createWritable();
			let done = false;
			return {
				write: (p) => w.write(p),
				async close() {
					await w.close();
					done = true;
					return handle.getFile();
				},
				async abort() {
					if (!done) await w.close().catch(() => {});
					await dir.removeEntry(name).catch(() => {});
				}
			};
		}
	};
}

/** Removes leftovers of downloads that were interrupted (a closed tab leaves its temporary files). */
export async function purgeStale(
	dir: {
		entries(): AsyncIterable<[string, { getFile?: () => Promise<{ lastModified: number }> }]>;
		removeEntry(n: string): Promise<void>;
	},
	maxAgeMs: number,
	now = Date.now()
) {
	for await (const [name, h] of dir.entries()) {
		if (!name.startsWith('dl-')) continue;
		const f = await h.getFile?.().catch(() => null);
		if (!f || now - f.lastModified > maxAgeMs) await dir.removeEntry(name).catch(() => {});
	}
}

/** The browser's best output store: OPFS when it can write, else memory. */
export async function browserOutStore(): Promise<OutStore> {
	try {
		const storage = typeof navigator === 'undefined' ? undefined : navigator.storage;
		if (storage && typeof storage.getDirectory === 'function') {
			const root = await storage.getDirectory();
			const dir = await root.getDirectoryHandle('liro-dl', { create: true });
			const probe = await dir.getFileHandle('.probe', { create: true });
			if (typeof (probe as { createWritable?: unknown }).createWritable === 'function') {
				await dir.removeEntry('.probe').catch(() => {});
				void purgeStale(dir as never, 24 * 3_600_000).catch(() => {});
				return opfsOutStore(dir as unknown as OutDir);
			}
		}
	} catch {
		/* fall back to memory */
	}
	return memoryOutStore();
}
