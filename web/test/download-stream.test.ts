import { createHash } from 'node:crypto';
import { mockGateway } from '@liro/gateway-client';
import { describe, expect, it } from 'vitest';
import { DownloadFlow } from '../src/lib/download/model.ts';
import { type OutDir, opfsOutStore, purgeStale } from '../src/lib/download/outStore.ts';
import { rnd, send, world } from './support/world.ts';
import { inspect } from './support/zipcheck.ts';

const big = (n: number) => {
	const o = new Uint8Array(n);
	for (let k = 0; k < n; k += 65_536)
		crypto.getRandomValues(o.subarray(k, Math.min(n, k + 65_536)));
	return o;
};
const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

/** An OPFS directory in memory, recording every write so a test can see how big the pieces were and what is left. */
function fakeOpfs() {
	const files = new Map<string, { parts: Uint8Array[]; closed: boolean; modified: number }>();
	const writes: number[] = [];
	const dir: OutDir & {
		entries(): AsyncIterable<[string, { getFile: () => Promise<{ lastModified: number }> }]>;
	} = {
		async getFileHandle(name, o) {
			let f = files.get(name);
			if (!f) {
				if (!o?.create) throw new Error('NotFoundError');
				f = { parts: [], closed: false, modified: Date.now() };
				files.set(name, f);
			}
			const file = f;
			return {
				async createWritable() {
					return {
						async write(b: Uint8Array) {
							writes.push(b.length);
							file.parts.push(b.slice());
						},
						async close() {
							file.closed = true;
						}
					};
				},
				async getFile() {
					return new Blob(file.parts as BlobPart[]);
				}
			};
		},
		async removeEntry(name) {
			if (!files.delete(name)) throw new Error('NotFoundError');
		},
		entries() {
			return (async function* () {
				for (const [n, f] of files)
					yield [n, { getFile: async () => ({ lastModified: f.modified }) }] as const;
			})();
		}
	};
	return { dir, files, writes };
}

const ofSize = (n: number) => big(n);
// printable ASCII, so a string's length is its byte length
const asText = (b: Uint8Array) => {
	let out = '';
	for (let k = 0; k < b.length; k += 65_536)
		out += String.fromCharCode(...Array.from(b.subarray(k, k + 65_536), (x) => 97 + (x % 26)));
	return out;
};

describe('a download written to disk as it is verified', () => {
	it('a single large file goes to one temporary file in pieces no larger than a chunk, and comes back intact', async () => {
		const fs = fakeOpfs();
		const w = world(undefined, { outStore: async () => opfsOutStore(fs.dir) });
		const data = ofSize(5 * 1024 * 1024 + 321);
		const s = await send(w, [{ name: 'big.bin', body: asText(data) }]);
		const f = new DownloadFlow(w.source, s.docId, s.fragment);
		await f.open();
		await f.download();
		expect(f.state.phase).toBe('saved');
		const got = new Uint8Array(await (f.state.files[0]?.blob as Blob).arrayBuffer());
		expect(sha(got)).toBe(sha(new TextEncoder().encode(asText(data))));
		expect(Math.max(...fs.writes)).toBeLessThanOrEqual(1 << 20);
		expect(fs.files.size).toBe(1);
	}, 120_000);

	it('several files are written as one zip that Python and unzip read back byte for byte, empty files included', async () => {
		const fs = fakeOpfs();
		const w = world(undefined, { outStore: async () => opfsOutStore(fs.dir) });
		const a = 'a'.repeat(1_500_000);
		const s = await send(w, [
			{ name: 'a.txt', body: a },
			{ name: 'empty.txt', body: '' },
			{ name: 'Café – 日本.txt', body: 'hello' }
		]);
		const f = new DownloadFlow(w.source, s.docId, s.fragment);
		await f.open();
		await f.download();
		expect(f.state.files.map((x) => x.name)).toEqual(['liro-files.zip']);
		const zip = new Uint8Array(await (f.state.files[0]?.blob as Blob).arrayBuffer());
		const r = inspect(zip);
		expect(r.bad).toBeNull();
		expect(r.unzipOk).toBe(true);
		expect(r.entries['a.txt']?.[0]).toBe(sha(new TextEncoder().encode(a)));
		expect(r.entries['empty.txt']?.[1]).toBe(0);
		expect(r.entries['Café – 日本.txt']?.[0]).toBe(sha(new TextEncoder().encode('hello')));
	}, 120_000);

	it('a corrupted chunk leaves nothing behind and releases no file', async () => {
		const fs = fakeOpfs();
		const base = mockGateway({ config: { partSize: 512 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
		let corrupt = false;
		const gw = new Proxy(base, {
			get(t, prop, r) {
				if (prop === 'getBlob')
					return async (...a: Parameters<typeof t.getBlob>) => {
						const out = await t.getBlob(...a);
						if (corrupt && out.length > 100_000) out[out.length - 5000] ^= 1;
						return out;
					};
				return Reflect.get(t, prop, r);
			}
		});
		const w = world(undefined, { gateway: gw, outStore: async () => opfsOutStore(fs.dir) });
		const s = await send(w, [{ name: 'a.bin', body: 'z'.repeat(3 * 1024 * 1024) }]);
		const f = new DownloadFlow(w.source, s.docId, s.fragment);
		await f.open();
		corrupt = true;
		await f.download();
		expect(f.state.phase).toBe('failed');
		expect(f.state.files).toEqual([]);
		expect(fs.files.size).toBe(0);
	}, 120_000);

	it('cancelling mid-download removes the temporary files', async () => {
		const fs = fakeOpfs();
		const w = world(undefined, { outStore: async () => opfsOutStore(fs.dir) });
		const s = await send(w, [{ name: 'a.bin', body: 'z'.repeat(6 * 1024 * 1024) }]);
		const f = new DownloadFlow(w.source, s.docId, s.fragment);
		await f.open();
		const p = f.download();
		f.cancel();
		await p;
		expect(f.state.phase).toBe('ready');
		expect(fs.files.size).toBe(0);
	}, 120_000);
});

describe('leftovers of interrupted downloads', () => {
	it('are removed when old, kept when recent, and nothing else is touched', async () => {
		const fs = fakeOpfs();
		const now = Date.now();
		for (const [n, age] of [
			['dl-old.part', 48 * 3_600_000],
			['dl-new.part', 1000],
			['other.txt', 99 * 3_600_000]
		] as const) {
			await fs.dir.getFileHandle(n, { create: true });
			(fs.files.get(n) as { modified: number }).modified = now - age;
		}
		await purgeStale(fs.dir, 24 * 3_600_000, now);
		expect([...fs.files.keys()].sort()).toEqual(['dl-new.part', 'other.txt']);
	});
});

void rnd;
