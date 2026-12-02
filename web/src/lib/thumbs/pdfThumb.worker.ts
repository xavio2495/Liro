// Draws the first page of the SENDER's own PDF, in a worker of its own, for the preview image (nothing here ever sees a file
// from anyone else). pdf.js is loaded from the pinned vendored copy only after its hash matches; it runs without eval (its
// script engine and WebAssembly decoders are not loaded: those would need CSP loosened), fonts are drawn as outlines so no
// DOM is needed, and the page is rendered straight to an OffscreenCanvas at the size asked for. The reply is a bitmap.
// (The parser file must not be imported here: it takes over the worker it is imported into.)
import { fetchPinned } from './pdfLoad.ts';
import { PDFJS_PINS } from './pdfPins.ts';

export interface PdfRequest {
	data: ArrayBuffer;
	/** The directory the vendored files are served from, ending in a slash. */
	dir: string;
	/** The longer side of the drawn page, in pixels. */
	side: number;
}
export type PdfReply =
	{ ok: true; bitmap: ImageBitmap; width: number; height: number } | { ok: false; reason: string };

interface Viewport {
	width: number;
	height: number;
}
interface PdfPage {
	getViewport(o: { scale: number }): Viewport;
	render(o: { canvasContext: unknown; viewport: Viewport }): { promise: Promise<void> };
	cleanup(): void;
}
interface PdfDoc {
	getPage(n: number): Promise<PdfPage>;
	destroy(): Promise<void>;
}
interface PdfLib {
	GlobalWorkerOptions: { workerSrc: string };
	getDocument(src: unknown): { promise: Promise<PdfDoc>; destroy(): Promise<void> };
}

type Ctx = OffscreenCanvasRenderingContext2D;
interface CanvasAndContext {
	canvas: OffscreenCanvas | null;
	context: Ctx | null;
}
/** pdf.js asks its host for canvases; in a worker there is no document to make them with. */
class OffscreenFactory {
	create(width: number, height: number): CanvasAndContext {
		if (width <= 0 || height <= 0) throw new Error('Invalid canvas size');
		const canvas = new OffscreenCanvas(width, height);
		return { canvas, context: canvas.getContext('2d', { willReadFrequently: true }) };
	}
	reset(cc: CanvasAndContext, width: number, height: number) {
		if (!cc.canvas || width <= 0 || height <= 0) throw new Error('Invalid canvas size');
		cc.canvas.width = width;
		cc.canvas.height = height;
	}
	destroy(cc: CanvasAndContext) {
		if (cc.canvas) cc.canvas.width = cc.canvas.height = 0;
		cc.canvas = null;
		cc.context = null;
	}
	getNoAlphaContext(canvas: OffscreenCanvas) {
		return canvas.getContext('2d', { alpha: false, willReadFrequently: true });
	}
}
/** No DOM filters (those are SVG elements): the plain page is drawn without them. */
class NoFilters {
	addFilter() {
		return 'none';
	}
	addHCMFilter() {
		return 'none';
	}
	addAlphaFilter() {
		return 'none';
	}
	addLuminosityFilter() {
		return 'none';
	}
	addKnockoutFilter() {
		return 'none';
	}
	addHighlightHCMFilter() {
		return 'none';
	}
	addSelectionHCMFilter() {
		return 'none';
	}
	addSelectionFilter() {
		return 'none';
	}
	createSelectionStyle() {
		return null;
	}
	destroy() {}
}

/** Pixels pdf.js may decode for any one image in the file (a bomb costs the sender's own browser, nothing else). */
const MAX_IMAGE_PIXELS = 64 * 1024 * 1024;

export async function renderFirstPage(req: PdfRequest): Promise<PdfReply> {
	let doc: PdfDoc | undefined;
	let task: { destroy(): Promise<void> } | undefined;
	try {
		const libUrl = `${req.dir}pdf.min.mjs`;
		const workerUrl = `${req.dir}pdf.worker.min.mjs`;
		await fetchPinned(fetch, libUrl, PDFJS_PINS['pdf.min.mjs']);
		await fetchPinned(fetch, workerUrl, PDFJS_PINS['pdf.worker.min.mjs']);
		// pdf.js reads window.location when it starts its parser worker; a worker has none, so it would give up and run the
		// parser inside this one (and the parser takes over the worker it is imported into). The alias lets the parser start
		// in a worker of its own, and also makes the parser leave this worker alone should it ever be imported here.
		(self as unknown as { window: unknown }).window = self;
		// pdf.js parses in a worker of its own, started from workerSrc (same origin, so the existing worker-src allows it)
		const lib = (await import(/* @vite-ignore */ libUrl)) as PdfLib;
		lib.GlobalWorkerOptions.workerSrc = workerUrl;
		task = lib.getDocument({
			data: new Uint8Array(req.data),
			cMapUrl: `${req.dir}cmaps/`,
			cMapPacked: true,
			standardFontDataUrl: `${req.dir}standard_fonts/`,
			useWorkerFetch: false,
			useWasm: false,
			useSystemFonts: false,
			disableFontFace: true,
			isEvalSupported: false,
			enableXfa: false,
			isOffscreenCanvasSupported: true,
			disableWorkerRendering: true,
			maxImageSize: MAX_IMAGE_PIXELS,
			CanvasFactory: OffscreenFactory,
			FilterFactory: NoFilters,
			verbosity: 0
		});
		doc = await (task as unknown as { promise: Promise<PdfDoc> }).promise;
		const page = await doc.getPage(1);
		const natural = page.getViewport({ scale: 1 });
		if (!(natural.width > 0 && natural.height > 0)) return { ok: false, reason: 'empty page' };
		const scale = req.side / Math.max(natural.width, natural.height);
		const viewport = page.getViewport({ scale });
		const width = Math.max(1, Math.round(viewport.width));
		const height = Math.max(1, Math.round(viewport.height));
		const canvas = new OffscreenCanvas(width, height);
		const ctx = canvas.getContext('2d');
		if (!ctx) return { ok: false, reason: 'no canvas' };
		// a page has no background of its own; paper is white
		ctx.fillStyle = '#ffffff';
		ctx.fillRect(0, 0, width, height);
		await page.render({ canvasContext: ctx, viewport }).promise;
		page.cleanup();
		return { ok: true, bitmap: canvas.transferToImageBitmap(), width, height };
	} catch (e) {
		return { ok: false, reason: e instanceof Error ? e.message : 'the PDF could not be drawn' };
	} finally {
		try {
			await doc?.destroy();
			await task?.destroy();
		} catch {
			/* the worker is ended by its owner next */
		}
	}
}

self.onmessage = async (e: MessageEvent<PdfRequest>) => {
	const reply = await renderFirstPage(e.data);
	if (reply.ok) self.postMessage(reply, { transfer: [reply.bitmap] });
	else self.postMessage(reply);
};
