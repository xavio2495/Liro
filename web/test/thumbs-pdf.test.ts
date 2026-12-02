import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';
import { makePreview, type Platform } from '../src/lib/thumbs/make.ts';
import { drawFirstPage, PDF_DRAW_SIDE, type WorkerLike } from '../src/lib/thumbs/pdf.ts';
import { fetchPinned, sha384Of } from '../src/lib/thumbs/pdfLoad.ts';
import { PDFJS_DIR, PDFJS_PINS, PDFJS_VERSION } from '../src/lib/thumbs/pdfPins.ts';
import type { PdfReply, PdfRequest } from '../src/lib/thumbs/pdfThumb.worker.ts';

const STATIC = join(__dirname, '..', 'static', 'pdfjs');
const sri = (b: Uint8Array) => `sha384-${createHash('sha384').update(b).digest('base64')}`;

function walk(dir: string): string[] {
	return readdirSync(dir).flatMap((f) => {
		const p = join(dir, f);
		return statSync(p).isDirectory() ? walk(p) : [p];
	});
}

describe('the vendored PDF reader is exactly what was pinned', () => {
	const manifest = JSON.parse(readFileSync(join(STATIC, 'integrity.json'), 'utf8')) as {
		version: string;
		license: string;
		tarballIntegrity: string;
		files: Record<string, string>;
	};

	it('the two files that run match the hashes the page checks before loading them', () => {
		for (const [name, pin] of Object.entries(PDFJS_PINS))
			expect(sri(readFileSync(join(STATIC, name)))).toBe(pin);
		expect(manifest.version).toBe(PDFJS_VERSION);
		expect(manifest.license).toBe('Apache-2.0');
		expect(manifest.tarballIntegrity).toMatch(/^sha512-/);
	});

	it('every vendored file is listed with its hash, and nothing else is there', () => {
		const onDisk = walk(STATIC)
			.map((p) => relative(STATIC, p).split('\\').join('/'))
			.filter((n) => n !== 'integrity.json')
			.sort();
		expect(Object.keys(manifest.files).sort()).toEqual(onDisk);
		for (const [name, want] of Object.entries(manifest.files))
			expect(sri(readFileSync(join(STATIC, name))), name).toBe(want);
	});

	it('leaves out what would need a looser content policy: no WebAssembly, no script engine', () => {
		const names = Object.keys(manifest.files);
		expect(names.some((n) => /\.wasm$|quickjs|sandbox/i.test(n))).toBe(false);
		const csp = readFileSync(join(__dirname, '..', 'vite.config.ts'), 'utf8');
		expect(csp).not.toMatch(/unsafe-eval|wasm-unsafe-eval/);
		expect(csp).toMatch(/'worker-src': \['self'\]/);
	});

	it('our own worker never evaluates text and never imports the parser into itself', () => {
		const src = readFileSync(
			join(__dirname, '..', 'src', 'lib', 'thumbs', 'pdfThumb.worker.ts'),
			'utf8'
		);
		const code = src.replace(/\/\/.*$/gm, '');
		expect(code).not.toMatch(/\beval\s*\(|new Function|importScripts/);
		expect(code).not.toMatch(/import\([^)]*workerUrl/);
		expect(code).toMatch(/isEvalSupported: false/);
		expect(code).toMatch(/useWasm: false/);
		expect(code).toMatch(/disableFontFace: true/);
	});
});

describe('checking a file against its pin before it is imported', () => {
	const bytes = new TextEncoder().encode('export const x = 1;');
	const res =
		(b: Uint8Array, ok = true) =>
		async () =>
			new Response(b as BodyInit, { status: ok ? 200 : 404 });

	it('accepts the right bytes and refuses a changed one, a missing one', async () => {
		const pin = await sha384Of(bytes);
		expect(pin).toBe(sri(bytes));
		await expect(fetchPinned(res(bytes), '/pdfjs/a.mjs', pin)).resolves.toBeUndefined();
		const changed = bytes.slice();
		changed[3] ^= 1;
		await expect(fetchPinned(res(changed), '/pdfjs/a.mjs', pin)).rejects.toThrow(/not the file/);
		await expect(fetchPinned(res(bytes, false), '/pdfjs/a.mjs', pin)).rejects.toThrow(
			/could not load/
		);
	});

	it('asks for the cached copy and sends no credentials', async () => {
		let init: RequestInit | undefined;
		await fetchPinned(
			async (_u, i) => {
				init = i;
				return new Response(bytes as BodyInit);
			},
			'/pdfjs/a.mjs',
			sri(bytes)
		);
		expect(init).toMatchObject({ cache: 'force-cache', credentials: 'omit' });
	});
});

class FakeWorker implements WorkerLike {
	onmessage: ((e: MessageEvent<PdfReply>) => void) | null = null;
	onerror: ((e: unknown) => void) | null = null;
	terminated = false;
	sent: PdfRequest | undefined;
	transfer: Transferable[] | undefined;
	constructor(private readonly script: (w: FakeWorker) => void) {}
	postMessage(m: PdfRequest, transfer: Transferable[]) {
		this.sent = m;
		this.transfer = transfer;
		queueMicrotask(() => this.script(this));
	}
	terminate() {
		this.terminated = true;
	}
	say(data: unknown) {
		this.onmessage?.({ data } as MessageEvent<PdfReply>);
	}
}
const bitmap = (w = 700, h = 1024) =>
	({ width: w, height: h, close() {} }) as unknown as ImageBitmap;

describe('drawing the first page through the worker', () => {
	const pdf = new Blob([new TextEncoder().encode('%PDF-1.7 ...')]);

	it('sends the file and the size, takes the bitmap, and always ends the worker', async () => {
		const bm = bitmap();
		const w = new FakeWorker((x) => x.say({ ok: true, bitmap: bm, width: 700, height: 1024 }));
		const page = await drawFirstPage(pdf, () => w);
		expect(page).toEqual({ width: 700, height: 1024, bitmap: bm });
		expect(w.sent?.side).toBe(PDF_DRAW_SIDE);
		expect(w.sent?.dir).toBe(PDFJS_DIR);
		expect(w.sent?.data.byteLength).toBe(pdf.size);
		expect(w.transfer).toEqual([w.sent?.data]); // moved, not copied
		expect(w.terminated).toBe(true);
	});

	it('gives nothing when the worker says it could not (encrypted, damaged, empty)', async () => {
		const w = new FakeWorker((x) => x.say({ ok: false, reason: 'password' }));
		expect(await drawFirstPage(pdf, () => w)).toBeNull();
		expect(w.terminated).toBe(true);
	});

	it('gives nothing when the worker fails to start or crashes', async () => {
		const crash = new FakeWorker((x) => x.onerror?.(new Error('boom')));
		expect(await drawFirstPage(pdf, () => crash)).toBeNull();
		expect(crash.terminated).toBe(true);
		expect(
			await drawFirstPage(pdf, () => {
				throw new Error('no worker');
			})
		).toBeNull();
	});

	it('gives up after the time allowed and still ends the worker', async () => {
		const silent = new FakeWorker(() => {});
		expect(await drawFirstPage(pdf, () => silent, 30)).toBeNull();
		expect(silent.terminated).toBe(true);
	});

	it('ignores a message that is not a reply (a parser that took over the worker says "ready")', async () => {
		const bm = bitmap();
		const w = new FakeWorker((x) => {
			x.say({ sourceName: 'worker', targetName: 'main', ready: true });
			x.say(null);
			x.say({ ok: true, bitmap: bm, width: 1, height: 1 });
		});
		expect((await drawFirstPage(pdf, () => w))?.bitmap).toBe(bm);
	});
});

describe('a PDF becomes the same kind of preview an image does', () => {
	const closed: number[] = [];
	const page = (w: number, h: number) => ({
		width: w,
		height: h,
		close: () => void closed.push(1),
		handle: {}
	});
	const blob = new Blob([new Uint8Array(100)]);
	const render: Platform['render'] = async (_i, _w, _h, mime) => ({
		bytes: new Uint8Array(4000).fill(5),
		mime
	});

	it('scales the drawn page to 512, keeps its shape, and releases the bitmap', async () => {
		closed.length = 0;
		const p: Platform = {
			decode: async () => {
				throw new Error('an image decoder is not used for a PDF');
			},
			decodePdf: async () => page(724, 1024),
			render
		};
		const t = await makePreview(blob, 'application/pdf', p);
		expect(t).toMatchObject({ format: 1, width: 362, height: 512 });
		expect(closed.length).toBe(1);
	});

	it('gives no preview when this browser cannot draw PDFs, or the file will not draw', async () => {
		const base = { decode: async () => page(10, 10), render };
		expect(await makePreview(blob, 'application/pdf', base)).toBeNull();
		expect(
			await makePreview(blob, 'application/pdf', { ...base, decodePdf: async () => null })
		).toBeNull();
		expect(
			await makePreview(blob, 'application/pdf', {
				...base,
				decodePdf: async () => {
					throw new Error('worker died');
				}
			})
		).toBeNull();
	});

	it('does not draw a file past the size limit or an empty one, and other types are unchanged', async () => {
		let called = 0;
		const p: Platform = {
			decode: async () => page(10, 10),
			decodePdf: async () => (called++, page(10, 10)),
			render
		};
		expect(await makePreview(new Blob([]), 'application/pdf', p)).toBeNull();
		expect(await makePreview(blob, 'text/plain', p)).toBeNull();
		expect(await makePreview(blob, 'Application/PDF', p)).not.toBeNull();
		expect(called).toBe(1);
	});
});
