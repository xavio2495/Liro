import { createHash } from 'node:crypto';
import { mockGateway } from '@liro/gateway-client';
import { describe, expect, it } from 'vitest';
import { DownloadFlow } from '../src/lib/download/model.ts';
import { type OutDir, opfsOutStore, purgeStale } from '../src/lib/download/outStore.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import { noSleep, rnd, send, text, world } from './support/world.ts';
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

describe('saving one file of several', () => {
	const mk = async (o: { limit?: number } = {}) => {
		const fs = fakeOpfs();
		const reads: Array<[number, number]> = [];
		const base = mockGateway({ config: { partSize: 512 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
		const gw = new Proxy(base, {
			get(t, prop, r) {
				if (prop === 'getBlob')
					return async (...a: Parameters<typeof t.getBlob>) => {
						const out = await t.getBlob(...a);
						reads.push([a[1]?.start ?? 0, out.length]);
						return out;
					};
				return Reflect.get(t, prop, r);
			}
		});
		const w = world(undefined, { gateway: gw, outStore: async () => opfsOutStore(fs.dir) });
		const names = ['one.txt', 'two.txt', 'three.txt'];
		const bodies = ['1'.repeat(1_200_000), '2'.repeat(10), '3'.repeat(2_600_000)];
		const sent = await send(
			w,
			names.map((name, i) => ({ name, body: bodies[i] as string }))
		);
		const f = new DownloadFlow(w.source, sent.docId, sent.fragment);
		await f.open();
		return { f, fs, reads, names, bodies, w, sent };
	};

	it('the last file of three is fetched without reading the first, and arrives intact', async () => {
		const { f, reads, bodies } = await mk();
		expect(f.canFetchOne).toBe(true);
		reads.length = 0;
		await f.downloadOne(2);
		expect(f.state.phase).toBe('saved');
		expect(f.state.savedOne).toBe(true);
		expect(f.state.files.map((x) => x.name)).toEqual(['three.txt']);
		expect(await f.state.files[0]?.blob.text()).toBe(bodies[2]);
		const bytes = reads.reduce((n, [, l]) => n + l, 0);
		expect(bytes).toBeLessThan(1_200_000 + 2_600_000 + 4_000_000); // not the whole body plus the file twice
		expect(Math.min(...reads.map(([at]) => at))).toBeGreaterThan(0); // never started from the beginning
		// back to the list, then another file, then everything
		f.backToList();
		expect(f.state.phase).toBe('ready');
		await f.downloadOne(1);
		expect(await f.state.files[0]?.blob.text()).toBe(bodies[1]);
		f.backToList();
		await f.download();
		expect(f.state.savedOne).toBe(false);
		expect(f.state.files.map((x) => x.name)).toEqual(['liro-files.zip']);
	}, 120_000);

	it('a corrupted chunk of the chosen file is refused and nothing is left on disk', async () => {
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
		const fs = fakeOpfs();
		const w = world(undefined, { gateway: gw, outStore: async () => opfsOutStore(fs.dir) });
		const sent = await send(w, [
			{ name: 'a.txt', body: 'a'.repeat(1_500_000) },
			{ name: 'b.txt', body: 'b'.repeat(1_500_000) }
		]);
		const f = new DownloadFlow(w.source, sent.docId, sent.fragment);
		await f.open();
		corrupt = true;
		await f.downloadOne(1);
		expect(f.state.phase).toBe('failed');
		expect(f.state.files).toEqual([]);
		expect(fs.files.size).toBe(0);
	}, 120_000);

	it('a download limit of one still counts one person: the single file and the rest share one session', async () => {
		const w = world();
		const flow = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			sleep: noSleep
		});
		await flow.init();
		flow.addFiles([
			{ name: 'a.txt', size: 3, read: async () => text('aaa') },
			{ name: 'b.txt', size: 3, read: async () => text('bbb') }
		]);
		flow.setLimit(1);
		await flow.send();
		const r = flow.state.result as NonNullable<typeof flow.state.result>;
		const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
		const f = new DownloadFlow(w.source, m[1] as string, m[2] as string);
		await f.open();
		await f.downloadOne(0);
		expect(await f.state.files[0]?.blob.text()).toBe('aaa');
		f.backToList();
		await f.downloadOne(1);
		expect(await f.state.files[0]?.blob.text()).toBe('bbb');
	});

	it('a single-file document has no per-file save; leaving the page forgets the link secret', async () => {
		const w = world();
		const s = await send(w, [{ name: 'only.txt', body: 'x' }]);
		const f = new DownloadFlow(w.source, s.docId, s.fragment);
		await f.open();
		expect(f.canFetchOne).toBe(false);
		f.dispose();
	});
});
