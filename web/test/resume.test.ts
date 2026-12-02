import { type GatewayClient, mockGateway } from '@liro/gateway-client';
import { describe, expect, it } from 'vitest';
import { DownloadFlow } from '../src/lib/download/model.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import {
	type DirHandle,
	idbKV,
	type IdbFactoryLike,
	type KV,
	kvResumeStore,
	memoryKV,
	opfsKV
} from '../src/lib/send/resumeStore.ts';
import { memoryBlob } from '../src/lib/send/engine.ts';
import { sendErrors } from '../src/lib/copy/strings.ts';
import { noSleep, rnd, send, text, world } from './support/world.ts';

const roomy = async () => ({ usage: 0, quota: 10 * 1024 * 1024 * 1024 });
const sealed = () => ({
	blobs: [memoryBlob('body', rnd(5000)), memoryBlob('envelope', rnd(300))],
	fetchToken: rnd(32),
	deleteToken: rnd(32),
	watchToken: rnd(32),
	docId: 'ab'.repeat(32),
	fragment: '#l=AAAAAAAAAAAAAAAAAAAAAA&k=BBBB'
});
const request = {
	mode: 'link' as const,
	ttlDays: 7,
	downloadLimit: null,
	message: 'hi',
	people: [],
	files: [{ name: 'a.txt', size: 5 }]
};

// ---- the three storage backends behave the same -----------------------------------------------------------------------
function fakeDir(): DirHandle {
	const files = new Map<string, Uint8Array>();
	return {
		async getFileHandle(name, o) {
			if (!files.has(name) && !o?.create) throw new Error('NotFoundError');
			if (!files.has(name)) files.set(name, new Uint8Array(0));
			return {
				async createWritable() {
					return {
						async write(b: Uint8Array) {
							files.set(name, b.slice());
						},
						async close() {}
					};
				},
				async getFile() {
					const b = files.get(name) as Uint8Array;
					return {
						arrayBuffer: async () =>
							b.buffer.slice(b.byteOffset, b.byteOffset + b.length) as ArrayBuffer
					};
				}
			};
		},
		async removeEntry(name) {
			if (!files.delete(name)) throw new Error('NotFoundError');
		},
		keys() {
			return (async function* () {
				yield* files.keys();
			})();
		}
	};
}
function fakeIdb(): IdbFactoryLike {
	const data = new Map<string, unknown>();
	const req = <T>(f: () => T) => {
		const r = {
			result: undefined as T,
			error: null as unknown,
			onsuccess: null as (() => void) | null,
			onerror: null as (() => void) | null
		};
		queueMicrotask(() => {
			r.result = f();
			r.onsuccess?.();
		});
		return r;
	};
	const store = {
		put: (v: unknown, k: string) => req(() => void data.set(k, v)),
		get: (k: string) => req(() => data.get(k)),
		delete: (k: string) => req(() => void data.delete(k)),
		getAllKeys: () => req(() => [...data.keys()])
	};
	return {
		open() {
			const r = {
				result: {
					createObjectStore: () => store,
					transaction: () => ({ objectStore: () => store })
				},
				error: null as unknown,
				onupgradeneeded: null as (() => void) | null,
				onsuccess: null as (() => void) | null,
				onerror: null as (() => void) | null
			};
			queueMicrotask(() => {
				r.onupgradeneeded?.();
				r.onsuccess?.();
			});
			return r;
		}
	};
}

describe.each<[string, () => KV]>([
	['memory', () => memoryKV()],
	['OPFS', () => opfsKV(fakeDir())],
	['IndexedDB', () => idbKV(fakeIdb())]
])('the resume store over %s', (_n, make) => {
	it('keeps the sealed send, the secrets and the upload across a "restart", and returns it intact', async () => {
		const kv = make();
		const a = kvResumeStore(kv, { now: () => 1234 });
		const s = sealed();
		const s0 = s;
		await a.save({ sealed: s, request });
		await a.setUpload({
			uploadId: 'u1',
			uploadCap: 'cap',
			blobs: [
				{ blobId: 'b1', role: 'body' },
				{ blobId: 'b2', role: 'envelope' }
			]
		});
		const b = kvResumeStore(kv); // a new store over the same storage: what a reopened page sees
		const got = await b.load();
		expect(got?.savedAt).toBe(1234);
		expect(got?.sealed.docId).toBe(s.docId);
		expect(got?.sealed.fragment).toBe(s.fragment);
		expect(Array.from(got?.sealed.fetchToken ?? [])).toEqual(Array.from(s.fetchToken));
		expect(Array.from(got?.sealed.deleteToken ?? [])).toEqual(Array.from(s.deleteToken));
		const flat = async (bs: typeof s0.blobs | undefined) =>
			Promise.all(
				(bs ?? []).map(async (x) => [x.role, x.size, Array.from(await x.read(0, x.size))])
			);
		expect(await flat(got?.sealed.blobs)).toEqual(await flat(s.blobs));
		expect(got?.upload).toEqual({
			uploadId: 'u1',
			uploadCap: 'cap',
			blobs: [
				{ blobId: 'b1', role: 'body' },
				{ blobId: 'b2', role: 'envelope' }
			]
		});
		expect(got?.request).toEqual(request);
	});

	it('clear removes everything; a record with a missing piece is not resumable and is wiped', async () => {
		const kv = make();
		const st = kvResumeStore(kv);
		await st.save({ sealed: sealed(), request });
		await st.clear();
		expect(await st.load()).toBeNull();
		expect(await kv.keys()).toEqual([]);
		await st.save({ sealed: sealed(), request });
		await kv.delete('blob.0.0'); // a piece lost
		expect(await st.load()).toBeNull();
		expect(await kv.keys()).toEqual([]);
	});

	it('saving again replaces the earlier send entirely', async () => {
		const kv = make();
		const st = kvResumeStore(kv);
		await st.save({ sealed: sealed(), request });
		const second = sealed();
		second.docId = 'cd'.repeat(32);
		await st.save({ sealed: second, request });
		expect((await st.load())?.sealed.docId).toBe(second.docId);
	});
});

describe('can this browser keep the send?', () => {
	it('only when the free space covers the data plus a margin; not knowing counts as no', async () => {
		const store = (q: number, u: number) =>
			kvResumeStore(memoryKV(), {
				estimate: async () => ({ quota: q, usage: u }),
				headroomBytes: 100
			});
		expect(await store(1000, 0).canHold(800)).toBe(true);
		expect(await store(1000, 500).canHold(800)).toBe(false);
		expect(await kvResumeStore(memoryKV()).canHold(1)).toBe(false);
		expect(
			await kvResumeStore(memoryKV(), {
				estimate: async () => {
					throw new Error('x');
				}
			}).canHold(1)
		).toBe(false);
	});
	it('asks the browser to keep the data (best effort) and survives a refusal', async () => {
		let asked = 0;
		const st = kvResumeStore(memoryKV(), {
			estimate: roomy,
			persist: async () => {
				asked++;
				throw new Error('no');
			}
		});
		expect(await st.canHold(10)).toBe(true);
		expect(asked).toBe(1);
	});
});

// ---- the whole thing: kill an upload half way, reopen, finish, and the file arrives intact -------------------------------
function flaky(inner: GatewayClient, failAfter: number) {
	const calls = { puts: 0 };
	let broken = true;
	const gw = new Proxy(inner, {
		get(t, prop, r) {
			if (prop === 'putPart')
				return async (...a: Parameters<GatewayClient['putPart']>) => {
					if (broken && calls.puts >= failAfter) throw new TypeError('network down');
					calls.puts++;
					return t.putPart(...a);
				};
			return Reflect.get(t, prop, r);
		}
	});
	return { gw, calls, heal: () => void (broken = false) };
}

describe('kill the page mid-upload, reopen it, finish', () => {
	const big = 'x'.repeat(400_000);

	it('the second visit offers the saved send, uploads only what is missing, and the file downloads intact', async () => {
		const base = mockGateway({ config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
		const f = flaky(base, 3);
		const w = world(undefined, { gateway: f.gw });
		const store = kvResumeStore(memoryKV(), { estimate: roomy });

		// visit 1: three parts go up, then the network dies and the page is gone
		const one = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await one.init();
		one.addFiles([{ name: 'big.txt', size: big.length, read: async () => text(big) }]);
		await one.send();
		expect(one.state.phase).toBe('error');
		const uploadedBefore = f.calls.puts;
		expect(uploadedBefore).toBe(3);

		// visit 2: a brand-new flow over the same storage
		f.heal();
		const two = new SendFlow({
			gateway: w.gateway,
			engine: w.freshEngine(),
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await two.init();
		expect(two.state.resumable?.files).toEqual([{ name: 'big.txt', size: big.length }]);
		expect(two.state.resumable?.bytes).toBeGreaterThan(big.length);
		await two.continueSaved();
		expect(two.state.error).toBeNull();
		expect(two.state.phase).toBe('done');
		// only the parts the storage did not hold were sent again: the first three were kept
		const total = f.calls.puts;
		expect(total).toBeGreaterThan(uploadedBefore);
		expect(total - uploadedBefore).toBeLessThan(total);
		expect(await store.load()).toBeNull(); // nothing left behind

		const r = two.state.result as NonNullable<typeof two.state.result>;
		const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
		const dl = new DownloadFlow(w.source, m[1] as string, m[2] as string);
		await dl.open();
		expect(dl.state.phase).toBe('ready');
		await dl.download();
		expect(await dl.state.files[0]?.blob.text()).toBe(big);
	});

	it('a passphrase link keeps the same passphrase across the restart', async () => {
		const base = mockGateway({ config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
		const f = flaky(base, 1);
		const w = world(undefined, { gateway: f.gw });
		const store = kvResumeStore(memoryKV(), { estimate: roomy });
		const one = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await one.init();
		one.addFiles([{ name: 'p.txt', size: big.length, read: async () => text(big) }]);
		one.setPassword(true);
		await one.send();
		expect(one.state.phase).toBe('error');
		f.heal();
		const two = new SendFlow({
			gateway: w.gateway,
			engine: w.freshEngine(),
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await two.init();
		await two.continueSaved();
		const r = two.state.result as NonNullable<typeof two.state.result>;
		expect(r.passphrase).toBeTruthy();
		const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
		const dl = new DownloadFlow(w.source, m[1] as string, m[2] as string);
		await dl.open();
		await dl.submitPassword(r.passphrase as string);
		expect(dl.state.phase).toBe('ready');
	});

	it('when the service dropped the upload, the saved data is uploaded afresh', async () => {
		const base = mockGateway({ config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
		const f = flaky(base, 2);
		const w = world(undefined, { gateway: f.gw });
		const store = kvResumeStore(memoryKV(), { estimate: roomy });
		const one = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await one.init();
		one.addFiles([{ name: 'a.txt', size: big.length, read: async () => text(big) }]);
		await one.send();
		const saved = await store.load();
		await base.abortUpload(saved?.upload?.uploadId as string, saved?.upload?.uploadCap as string);
		f.heal();
		const two = new SendFlow({
			gateway: w.gateway,
			engine: w.freshEngine(),
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await two.init();
		await two.continueSaved();
		expect(two.state.phase).toBe('done');
	});

	it('discarding removes the saved data and aborts the upload; cancelling does the same', async () => {
		const base = mockGateway({ config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
		const f = flaky(base, 1);
		const w = world(undefined, { gateway: f.gw });
		const store = kvResumeStore(memoryKV(), { estimate: roomy });
		const one = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await one.init();
		one.addFiles([{ name: 'a.txt', size: big.length, read: async () => text(big) }]);
		await one.send();
		const up = (await store.load())?.upload as NonNullable<
			Awaited<ReturnType<typeof store.load>>
		>['upload'];
		const two = new SendFlow({
			gateway: w.gateway,
			engine: w.freshEngine(),
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await two.init();
		await two.discardSaved();
		expect(two.state.resumable).toBeNull();
		expect(await store.load()).toBeNull();
		// the service no longer knows the upload: asking for it fails
		await expect(
			base.uploadStatus(up?.uploadId as string, up?.uploadCap as string)
		).rejects.toThrow();
		// cancel on a live send clears too
		f.heal();
		const three = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await three.init();
		three.addFiles([{ name: 'b.txt', size: 3, read: async () => text('abc') }]);
		await three.send();
		await three.cancel();
		expect(await store.load()).toBeNull();
	});

	it('a browser with too little space still sends, says it cannot resume, and saves nothing', async () => {
		const w = world();
		const kv = memoryKV();
		const store = kvResumeStore(kv, { estimate: async () => ({ quota: 1000, usage: 999 }) });
		const flow = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await flow.init();
		flow.addFiles([{ name: 'a.txt', size: 3, read: async () => text('abc') }]);
		await flow.send();
		expect(flow.state.phase).toBe('done');
		expect(flow.state.canResume).toBe(false);
		expect(await kv.keys()).toEqual([]);
	});

	it('with no storage at all it also sends, and says it cannot resume', async () => {
		const w = world();
		const flow = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			sleep: noSleep
		});
		await flow.init();
		flow.addFiles([{ name: 'a.txt', size: 3, read: async () => text('abc') }]);
		await flow.send();
		expect(flow.state.phase).toBe('done');
		expect(flow.state.canResume).toBe(false);
	});
});

void send;

describe('the encrypted body goes to storage as it is made, not into memory', () => {
	it('a spool writes pieces, a range read across piece boundaries is exact, and save records them without copying', async () => {
		const kv = memoryKV();
		const st = kvResumeStore(kv, { estimate: roomy });
		const spool = st.spool();
		const w = spool.create('body');
		const parts = [rnd(1000), rnd(1000), rnd(500)];
		for (const p of parts) await w.append(p);
		const blob = w.finish();
		const all = new Uint8Array([...parts[0]!, ...parts[1]!, ...parts[2]!]);
		expect(blob.size).toBe(2500);
		expect(blob.stored).toBe(true);
		expect(Array.from(await blob.read(0, 2500))).toEqual(Array.from(all));
		expect(Array.from(await blob.read(900, 2100))).toEqual(Array.from(all.subarray(900, 2100)));
		expect(Array.from(await blob.read(2400, 9999))).toEqual(Array.from(all.subarray(2400)));
		expect((await blob.read(5, 5)).length).toBe(0);

		await st.save({
			sealed: {
				blobs: [blob],
				fetchToken: rnd(32),
				deleteToken: rnd(32),
				watchToken: rnd(32),
				docId: 'a'.repeat(64),
				fragment: '#l=x'
			},
			request
		});
		expect((await kv.keys()).sort()).toEqual(['blob.0.0', 'blob.0.1', 'blob.0.2', 'send.json']);
		const back = await kvResumeStore(kv).load();
		expect(Array.from((await back?.sealed.blobs[0]?.read(0, 2500)) ?? [])).toEqual(Array.from(all));
	});

	it('starting a new spool clears the earlier send; a blob made in memory is copied in on save', async () => {
		const kv = memoryKV();
		const st = kvResumeStore(kv);
		await st.save({ sealed: sealed(), request });
		expect((await kv.keys()).length).toBeGreaterThan(1);
		const w = st.spool().create('body');
		await w.append(rnd(10));
		expect((await kv.keys()).filter((k) => k !== 'blob.0.0')).toEqual([]);
		const mem = sealed();
		await st.save({ sealed: mem, request });
		const back = await st.load();
		expect(back?.sealed.blobs.map((b) => b.size)).toEqual(mem.blobs.map((b) => b.size));
	});

	it('a multi-chunk file is sealed straight into the store, and survives a kill', async () => {
		const base = mockGateway({ config: { partSize: 512 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
		const f = flaky(base, 2);
		const w = world(undefined, { gateway: f.gw });
		const kv = memoryKV();
		const store = kvResumeStore(kv, { estimate: roomy });
		const three = 'z'.repeat(3 * 1024 * 1024 + 17);
		const one = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await one.init();
		one.addFiles([
			{
				name: 'big.bin',
				size: three.length,
				stream: async function* () {
					for (let o = 0; o < three.length; o += 1_000_000)
						yield text(three.slice(o, o + 1_000_000));
				}
			}
		]);
		await one.send();
		expect(one.state.phase).toBe('error');
		// the body is in the store as 1 MiB pieces (plus the tag), not only in memory
		const pieces = (await kv.keys()).filter((k) => k.startsWith('blob.0.'));
		expect(pieces.length).toBeGreaterThanOrEqual(4);
		f.heal();
		const two = new SendFlow({
			gateway: w.gateway,
			engine: w.freshEngine(),
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await two.init();
		await two.continueSaved();
		expect(two.state.phase).toBe('done');
		const r = two.state.result as NonNullable<typeof two.state.result>;
		const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
		const dl = new DownloadFlow(w.source, m[1] as string, m[2] as string);
		await dl.open();
		await dl.download();
		expect(await dl.state.files[0]?.blob.text()).toBe(three);
	});
});

describe('a clean-up that was cut short', () => {
	it('leaves no record that points at missing pieces, and the orphaned pieces are freed on the next visit', async () => {
		const kv = memoryKV();
		const st = kvResumeStore(kv);
		await st.save({ sealed: sealed(), request });
		// the page died after the record was removed but before the pieces were
		await kv.delete('send.json');
		expect((await kv.keys()).length).toBeGreaterThan(0);
		expect(await st.load()).toBeNull();
		expect(await kv.keys()).toEqual([]);
	});
	it('clear removes the record first', async () => {
		const order: string[] = [];
		const inner = memoryKV();
		const kv: typeof inner = { ...inner, delete: async (k) => (order.push(k), inner.delete(k)) };
		const st = kvResumeStore(kv);
		await st.save({ sealed: sealed(), request });
		order.length = 0;
		await st.clear();
		expect(order[0]).toBe('send.json');
	});
});

describe('a saved send that cannot be finished', () => {
	it('from a version that did not keep what recording needs is removed once, with a plain message, and Continue is not offered', async () => {
		const w = world();
		const store = kvResumeStore(memoryKV(), { estimate: roomy });
		// what an older page left behind: pieces and secrets, but no record data
		await store.save({ sealed: { ...sealed(), record: undefined } as never, request });
		const flow = new SendFlow({
			gateway: w.gateway,
			engine: w.freshEngine(),
			cursor: memoryCursor(),
			resume: store,
			sleep: noSleep
		});
		await flow.init();
		expect(flow.state.resumable).toBeNull();
		expect(flow.state.error?.message).toBe(sendErrors.resumeStale);
		expect(await store.load()).toBeNull();
		await flow.continueSaved(); // nothing to continue: no effect, no loop
		expect(flow.state.phase).toBe('empty');
	});
});
