// The page's side of the PDF preview: the sender's PDF goes to a worker of its own, which answers with the first page drawn as
// a bitmap, and the worker is always ended afterwards (it holds the whole file and a parser, nothing is kept). A file that
// will not draw within the time, or any failure, gives no preview: sending never waits on this.
import { PDFJS_DIR } from './pdfPins.ts';
import type { PdfReply, PdfRequest } from './pdfThumb.worker.ts';

/** The longer side the page is drawn at: twice the preview's, so scaling down smooths the text. */
export const PDF_DRAW_SIDE = 1024;
export const PDF_TIMEOUT_MS = 20_000;

export interface PdfPage {
	width: number;
	height: number;
	bitmap: ImageBitmap;
}

export function pdfAvailable(): boolean {
	return (
		typeof Worker === 'function' &&
		typeof OffscreenCanvas === 'function' &&
		typeof createImageBitmap === 'function'
	);
}

export interface WorkerLike {
	onmessage: ((e: MessageEvent<PdfReply>) => void) | null;
	onerror: ((e: unknown) => void) | null;
	postMessage(m: PdfRequest, transfer: Transferable[]): void;
	terminate(): void;
}

/** The first page of a PDF as a bitmap, or null. `start` makes the worker (injected so the protocol is tested without a browser). */
export async function drawFirstPage(
	file: Blob,
	start: () => WorkerLike,
	timeoutMs = PDF_TIMEOUT_MS,
	dir = PDFJS_DIR
): Promise<PdfPage | null> {
	let worker: WorkerLike | undefined;
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		const data = await file.arrayBuffer();
		worker = start();
		const w = worker;
		const reply = await new Promise<PdfReply | null>((resolve) => {
			timer = setTimeout(() => resolve(null), timeoutMs);
			w.onmessage = (e) => {
				if (typeof (e.data as { ok?: unknown } | null)?.ok === 'boolean') resolve(e.data);
			};
			w.onerror = () => resolve(null);
			w.postMessage({ data, dir, side: PDF_DRAW_SIDE }, [data]);
		});
		return reply?.ok ? { width: reply.width, height: reply.height, bitmap: reply.bitmap } : null;
	} catch {
		return null;
	} finally {
		clearTimeout(timer);
		worker?.terminate();
	}
}

export function startPdfWorker(): WorkerLike {
	return new Worker(new URL('./pdfThumb.worker.ts', import.meta.url), {
		type: 'module'
	}) as unknown as WorkerLike;
}
