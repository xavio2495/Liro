// Previews of images, made in the browser at seal time (SPEC-ENVELOPE-V2 §6.2): decode, scale to at most 512 px on the
// longer side, re-encode. Re-encoding from decoded pixels removes the original's metadata (location, camera, edit history) by
// construction. The platform (decoder, canvas) is injected so the logic is tested without a browser.
import { v2 } from '@liro/envelope';

export const PREVIEW_TYPES = new Set([
	'image/jpeg',
	'image/png',
	'image/webp',
	'image/gif',
	'image/avif',
	'image/bmp'
]);
/** An image bigger than this is not decoded for a preview (a decompression bomb costs the sender's own browser). */
export const MAX_SOURCE_BYTES = 64 * 1024 * 1024;
export const MAX_SOURCE_PIXELS = 100_000_000;

export interface Platform {
	decode(file: Blob): Promise<{ width: number; height: number; close(): void; handle: unknown }>;
	/** Draws the decoded image at `width` x `height` and encodes it; the returned type is what the browser really produced. */
	render(
		image: { handle: unknown },
		width: number,
		height: number,
		mime: string,
		quality: number
	): Promise<{ bytes: Uint8Array; mime: string } | null>;
}

const FORMAT_OF: Record<string, v2.ThumbFormat> = {
	'image/webp': v2.THUMB_FORMAT.webp,
	'image/jpeg': v2.THUMB_FORMAT.jpeg,
	'image/png': v2.THUMB_FORMAT.png
};
const LIMIT = v2.THUMB_CLASSES[v2.THUMB_CLASSES.length - 1] as number;

/** A preview for an image, or null (not an image we preview, too large to decode, or it does not fit the biggest class). */
export async function makePreview(file: Blob, type: string, p: Platform): Promise<v2.Thumb | null> {
	if (!PREVIEW_TYPES.has(type.toLowerCase()) || file.size === 0 || file.size > MAX_SOURCE_BYTES)
		return null;
	let img: Awaited<ReturnType<Platform['decode']>> | undefined;
	try {
		img = await p.decode(file);
		const { width, height } = img;
		if (!(width > 0 && height > 0) || width * height > MAX_SOURCE_PIXELS) return null;
		const scale = Math.min(1, v2.THUMB_MAX_SIDE / Math.max(width, height));
		const w = Math.max(1, Math.round(width * scale));
		const h = Math.max(1, Math.round(height * scale));
		for (const [mime, qualities] of [
			['image/webp', [0.8, 0.65, 0.5, 0.35]],
			['image/jpeg', [0.8, 0.65, 0.5, 0.35]],
			['image/png', [1]]
		] as const) {
			for (const q of qualities) {
				const out = await p.render(img, w, h, mime, q);
				if (!out) continue;
				const format = FORMAT_OF[out.mime];
				// the browser may answer with another type than asked (it falls back to PNG): take what it made if it fits
				if (format !== undefined && out.bytes.length > 0 && 10 + out.bytes.length <= LIMIT)
					return { format, width: w, height: h, bytes: out.bytes };
			}
		}
		return null;
	} catch {
		return null;
	} finally {
		img?.close();
	}
}

/** The browser's decoder and canvas. */
export function browserPlatform(): Platform | null {
	if (typeof createImageBitmap !== 'function') return null;
	const canvas = (w: number, h: number) =>
		typeof OffscreenCanvas === 'function'
			? new OffscreenCanvas(w, h)
			: Object.assign(document.createElement('canvas'), { width: w, height: h });
	return {
		async decode(file) {
			const bmp = await createImageBitmap(file);
			return { width: bmp.width, height: bmp.height, close: () => bmp.close(), handle: bmp };
		},
		async render(image, width, height, mime, quality) {
			const c = canvas(width, height);
			const ctx = c.getContext('2d') as
				CanvasRenderingContext2D | OffscreenCanvasRenderingContext2D | null;
			if (!ctx) return null;
			ctx.drawImage(image.handle as ImageBitmap, 0, 0, width, height);
			const blob =
				'convertToBlob' in c
					? await (c as OffscreenCanvas).convertToBlob({ type: mime, quality })
					: await new Promise<Blob | null>((r) =>
							(c as HTMLCanvasElement).toBlob(r, mime, quality)
						);
			if (!blob) return null;
			return { bytes: new Uint8Array(await blob.arrayBuffer()), mime: blob.type };
		}
	};
}
