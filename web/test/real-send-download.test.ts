import { v2 } from '@liro/envelope';
import { mockGateway } from '@liro/gateway-client';
import { describe, expect, it } from 'vitest';
import { FLAG } from '../src/lib/chain/fake.ts';
import { readerFromViews } from '../src/lib/chain/views.ts';
import { DownloadFlow, verdictOf } from '../src/lib/download/model.ts';
import { realDocSource } from '../src/lib/download/realSource.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import { webpOfSize } from './support/images.ts';
import { noSleep, PIN, send, text, world } from './support/world.ts';

const open = async (w: ReturnType<typeof world>, docId: string, fragment: string) => {
	const f = new DownloadFlow(w.source, docId, fragment);
	await f.open();
	return f;
};

describe('a real send and a real download, on the in-memory chain and gateway', () => {
	it('a link: sealed in the page, anchored through the relayer, verified, opened and decrypted', async () => {
		const w = world();
		const s = await send(w, [{ name: 'hello.txt', body: 'hello from the page' }], {
			message: 'for you'
		});
		expect(s.fragment).toMatch(/^#l=[A-Za-z0-9_-]{22}&k=[A-Za-z0-9_-]{43}$/);
		const f = await open(w, s.docId, s.fragment);
		expect(f.state.phase).toBe('ready');
		expect(verdictOf(f.state.view as NonNullable<typeof f.state.view>)).toBe('authentic');
		expect(f.state.view).toMatchObject({ kind: 'ok', sender: null, requiresPassword: false });
		expect(f.state.contents?.files).toEqual([{ name: 'hello.txt', size: 19 }]);
		expect(f.state.contents?.message).toBe('for you');
		await f.download();
		expect(f.state.phase).toBe('saved');
		expect(await f.state.files[0]?.blob.text()).toBe('hello from the page');
	});

	it('several files come back as one zip', async () => {
		const w = world();
		const s = await send(w, [
			{ name: 'a.txt', body: 'aaa' },
			{ name: 'b.txt', body: 'bbbb' }
		]);
		const f = await open(w, s.docId, s.fragment);
		expect(f.state.contents?.files.map((x) => x.name)).toEqual(['a.txt', 'b.txt']);
		await f.download();
		expect(f.state.files.map((x) => x.name)).toEqual(['liro-files.zip']);
	});

	it('a passphrase link locks until the right passphrase; a wrong one is refused with the same sentence', async () => {
		const w = world();
		const s = await send(w, [{ name: 'secret.txt', body: 'top secret' }], { passphrase: true });
		const f = await open(w, s.docId, s.fragment);
		expect(f.state.phase).toBe('locked');
		await f.submitPassword('wrong-wrong-wrong-wrong-wrong-wrong-wrong');
		expect(f.state.phase).toBe('locked');
		expect(f.state.passwordError).toBeTruthy();
		await f.submitPassword(s.passphrase as string);
		expect(f.state.phase).toBe('ready');
		await f.download();
		expect(await f.state.files[0]?.blob.text()).toBe('top secret');
	});

	it('a link cut off before its key is incomplete, and nothing is wrong with the file', async () => {
		const w = world();
		const s = await send(w, [{ name: 'a.txt', body: 'x' }]);
		const f = await open(w, s.docId, s.fragment.replace(/&k=.*/, ''));
		expect(f.state.phase).toBe('incomplete');
	});

	it('a document the chain never recorded is not shown as authentic', async () => {
		const w = world();
		const s = await send(w, [{ name: 'a.txt', body: 'x' }]);
		// a second, empty world has the same gateway but a chain that knows nothing
		const other = world();
		const source = realDocSource({
			gateway: w.gateway,
			reader: readerFromViews(other.chain, other.chain),
			keys: { resolve: async () => null, account20: () => new Uint8Array(20) },
			expected: {
				chainId: w.ctx.chainId,
				evmChainId: w.ctx.evmChainId,
				appId: w.ctx.appId,
				purpose: w.ctx.purpose
			},
			contract: { address: w.ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] }
		});
		const f = new DownloadFlow(source, s.docId, s.fragment);
		await f.open();
		expect(f.state.phase).not.toBe('ready');
		expect(['mismatch', 'unreachable']).toContain(f.state.phase);
	});

	it('an unknown id is expired', async () => {
		const w = world();
		const f = await open(w, '00'.repeat(32), `#l=${'A'.repeat(22)}&k=${'A'.repeat(43)}`);
		expect(f.state.phase).toBe('expired');
	});

	it('a room that does not allow anonymous senders refuses to record', async () => {
		const w = world(0);
		const flow = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			sleep: noSleep
		});
		await flow.init();
		flow.addFiles([{ name: 'a.txt', size: 1, read: async () => text('x') }]);
		await flow.send();
		// the signer is an anonymous key; the chain accepts the anchor (the relayer may), the VERIFIER refuses the signer
		const r = flow.state.result;
		expect(r).not.toBeNull();
		if (r) {
			const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
			const f = await open(w, m[1] as string, m[2] as string);
			expect(f.state.phase).toBe('mismatch');
			expect(
				f.state.view?.kind === 'mismatch' && f.state.view.proof.some((c) => c.status === 'fail')
			).toBe(true);
		}
	});
});

describe('the file list comes from the small index, not from the body', () => {
	it('unlock reads the index and a few body chunks only; the rest of the body is read when the person downloads', async () => {
		const base = mockGateway({ config: { partSize: 512 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
		const reads: number[] = [];
		const gw = new Proxy(base, {
			get(t, prop, r) {
				if (prop === 'getBlob')
					return async (...a: Parameters<typeof t.getBlob>) => {
						const out = await t.getBlob(...a);
						reads.push(out.length);
						return out;
					};
				return Reflect.get(t, prop, r);
			}
		});
		const w = world(undefined, { gateway: gw });
		const body = 'q'.repeat(12 * 1024 * 1024);
		const s = await send(w, [{ name: 'big.bin', body }], { message: 'hello' });
		const f = await open(w, s.docId, s.fragment);
		expect(f.state.phase).toBe('ready');
		expect(f.state.contents?.files).toEqual([{ name: 'big.bin', size: body.length }]);
		expect(f.state.contents?.message).toBe('hello');
		const beforeDownload = reads.reduce((n, x) => n + x, 0);
		expect(beforeDownload).toBeLessThan(5 * 1024 * 1024); // the index plus at most four chunks, not 12 MiB
		await f.download();
		expect(f.state.phase).toBe('saved');
		expect((await f.state.files[0]?.blob.text())?.length).toBe(body.length);
		expect(reads.reduce((n, x) => n + x, 0)).toBeGreaterThan(12 * 1024 * 1024);
	}, 120_000);

	it('a download limit of one counts one person once, however many ranges they read', async () => {
		const w = world();
		const flow = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			sleep: noSleep
		});
		await flow.init();
		flow.addFiles([{ name: 'a.txt', size: 5, read: async () => text('hello') }]);
		flow.setLimit(1);
		await flow.send();
		const r = flow.state.result as NonNullable<typeof flow.state.result>;
		const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
		const f = await open(w, m[1] as string, m[2] as string);
		expect(f.state.phase).toBe('ready');
		await f.download();
		expect(f.state.phase).toBe('saved');
		expect(await f.state.files[0]?.blob.text()).toBe('hello');
		// a second person is refused: the one session was used
		const again = await open(w, m[1] as string, m[2] as string);
		expect(again.state.phase).not.toBe('ready');
	});

	it('a wrong passphrase on an indexed document is still just "wrong password"', async () => {
		const w = world();
		const s = await send(w, [{ name: 'a.txt', body: 'abc' }], { passphrase: true });
		const f = await open(w, s.docId, s.fragment);
		await f.submitPassword('not-the-right-words-at-all-nope-never-no');
		expect(f.state.phase).toBe('locked');
	});
});

describe('a password link carries no key, so it can be mailed as a bare /d/<docId>', () => {
	it('opens with an empty fragment and the passphrase; has no k= in the link it hands out', async () => {
		const w = world();
		const s = await send(w, [{ name: 'a.txt', body: 'mail me' }], { passphrase: true });
		expect(s.fragment).toMatch(/^#l=[A-Za-z0-9_-]{22}$/);
		for (const frag of ['', s.fragment]) {
			const f = await open(w, s.docId, frag);
			expect(f.state.phase).toBe('locked');
			await f.submitPassword(s.passphrase as string);
			expect(f.state.phase).toBe('ready');
			await f.download();
			expect(await f.state.files[0]?.blob.text()).toBe('mail me');
		}
	});

	it('a key link with an empty fragment is just incomplete', async () => {
		const w = world();
		const s = await send(w, [{ name: 'a.txt', body: 'x' }]);
		expect((await open(w, s.docId, '')).state.phase).toBe('incomplete');
	});
});

describe('previews of images, end to end', () => {
	const preview =
		(n: number, w = 320, h = 200) =>
		async () => ({
			format: 1 as const,
			width: w,
			height: h,
			bytes: webpOfSize(w, h, n)
		});
	const sendFiles = async (
		w: ReturnType<typeof world>,
		files: Array<{ name: string; preview?: ReturnType<typeof preview> }>
	) => {
		const flow = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			sleep: noSleep
		});
		await flow.init();
		flow.addFiles(
			files.map((f, i) => ({
				name: f.name,
				size: 3,
				type: 'image/png',
				read: async () => text(`f${i}.`.slice(0, 3)),
				...(f.preview ? { preview: f.preview } : {})
			}))
		);
		await flow.send();
		const r = flow.state.result as NonNullable<typeof flow.state.result>;
		const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
		return { docId: m[1] as string, fragment: m[2] as string };
	};

	it('previews of two of three files reach the page, by file index, after the list is shown', async () => {
		const w = world();
		const s = await sendFiles(w, [
			{ name: 'a.png', preview: preview(2000) },
			{ name: 'b.txt' },
			{ name: 'c.png', preview: preview(30_000, 100, 100) }
		]);
		const f = await open(w, s.docId, s.fragment);
		expect(f.state.phase).toBe('ready');
		await new Promise((r) => setTimeout(r, 50));
		expect([...f.state.previews.keys()].sort()).toEqual([0, 2]);
		const b = f.state.previews.get(2) as Blob;
		expect(b.type).toBe('image/webp');
		expect(b.size).toBe(30_000);
	});

	it('a failing preview maker costs only that preview', async () => {
		const w = world();
		const s = await sendFiles(w, [
			{
				name: 'a.png',
				preview: async () => {
					throw new Error('decoder crashed');
				}
			},
			{ name: 'b.png', preview: preview(500) }
		]);
		const f = await open(w, s.docId, s.fragment);
		await new Promise((r) => setTimeout(r, 50));
		expect([...f.state.previews.keys()]).toEqual([1]);
		await f.download();
		expect(f.state.phase).toBe('saved');
	});

	it('a document with no previews shows none, and the files still arrive', async () => {
		const w = world();
		const s = await send(w, [{ name: 'a.txt', body: 'plain' }]);
		const f = await open(w, s.docId, s.fragment);
		await new Promise((r) => setTimeout(r, 20));
		expect(f.state.previews.size).toBe(0);
		await f.download();
		expect(await f.state.files[0]?.blob.text()).toBe('plain');
	});
});

describe('a preview that lies about its size never becomes an image on the page', () => {
	it('is dropped, and the rest of the document is untouched', async () => {
		const w = world();
		const flow = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			sleep: noSleep
		});
		await flow.init();
		flow.addFiles([
			{
				name: 'bomb.png',
				size: 3,
				type: 'image/png',
				read: async () => text('abc'),
				// declares 100 x 100 but the bytes' own header says 16384 x 16384
				preview: async () => ({
					format: 1,
					width: 100,
					height: 100,
					bytes: webpOfSize(16384, 16384, 600)
				})
			},
			{
				name: 'honest.png',
				size: 3,
				type: 'image/png',
				read: async () => text('def'),
				preview: async () => ({ format: 1, width: 64, height: 64, bytes: webpOfSize(64, 64, 600) })
			}
		]);
		await flow.send();
		const r = flow.state.result as NonNullable<typeof flow.state.result>;
		const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
		const f = await open(w, m[1] as string, m[2] as string);
		await new Promise((res) => setTimeout(res, 50));
		expect([...f.state.previews.keys()]).toEqual([1]);
		await f.download();
		expect(f.state.phase).toBe('saved');
	});
});

describe('the same send finished twice', () => {
	it('the second attempt to record sees the document already on chain and succeeds with the same time', async () => {
		const w = world();
		let captured:
			| { s: Parameters<typeof w.engine.record>[0]; ctx: Parameters<typeof w.engine.record>[2] }
			| undefined;
		const spy = {
			...w.engine,
			record: async (...a: Parameters<typeof w.engine.record>) => {
				captured = { s: a[0], ctx: a[2] };
				return w.engine.record(...a);
			}
		};
		const flow = new SendFlow({
			gateway: w.gateway,
			engine: spy,
			cursor: memoryCursor(),
			sleep: noSleep
		});
		await flow.init();
		flow.addFiles([{ name: 'a.txt', size: 3, read: async () => text('abc') }]);
		await flow.send();
		expect(flow.state.phase).toBe('done');
		const c = captured as NonNullable<typeof captured>;
		// a second tab resumes the very same send, with an engine that remembers nothing
		const again = await w.freshEngine().record(c.s, undefined, c.ctx);
		expect(again.recordedAt).toBe(flow.state.result?.recordedAt);
	});

	it('a genuinely different failure is still a failure', async () => {
		const w = world();
		const eng = w.freshEngine();
		const s = await eng.seal(
			{
				files: [{ name: 'a.txt', size: 3, read: async () => text('abc') }],
				mode: 'link',
				people: [],
				ttlDays: 7,
				downloadLimit: null
			},
			undefined
		);
		const bad = {
			...s,
			record: { ...(s.record as Record<string, string | number>), roomId: '00'.repeat(32) }
		};
		await expect(
			eng.record(bad, undefined, { blobIds: { body: 'x', envelope: 'y' }, uploadCap: 'cap' })
		).rejects.toBeTruthy();
	});
});
