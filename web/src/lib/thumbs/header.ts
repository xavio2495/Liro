// A preview's image bytes come from the sender and go to the browser's decoder. A few hundred bytes can declare an enormous
// picture (a decompression bomb), so before one becomes a `blob:` address the container's own header is read: the magic must
// match the declared format and the header's own width and height must equal the declared ones and be at most 512. Anything
// else is dropped. This reads only the first bytes and never decodes pixels.
import { v2 } from '@liro/envelope';

const MAX = v2.THUMB_MAX_SIDE;
const u32be = (b: Uint8Array, o: number) =>
	(((b[o] as number) << 24) |
		((b[o + 1] as number) << 16) |
		((b[o + 2] as number) << 8) |
		(b[o + 3] as number)) >>>
	0;
const u16be = (b: Uint8Array, o: number) => ((b[o] as number) << 8) | (b[o + 1] as number);
const u16le = (b: Uint8Array, o: number) => (b[o] as number) | ((b[o + 1] as number) << 8);
const ascii = (b: Uint8Array, o: number, s: string) =>
	[...s].every((c, i) => b[o + i] === c.charCodeAt(0));

export type Dimensions = { width: number; height: number } | null;

export function pngDimensions(b: Uint8Array): Dimensions {
	const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
	if (b.length < 33 || !sig.every((x, i) => b[i] === x)) return null;
	// the first chunk must be IHDR, 13 bytes long
	if (u32be(b, 8) !== 13 || !ascii(b, 12, 'IHDR')) return null;
	// an animated PNG announces itself with an acTL chunk before the first IDAT: its frames multiply what a decoder allocates
	let o = 33;
	for (let chunks = 0; chunks < 64 && o + 8 <= b.length; chunks++) {
		const len = u32be(b, o);
		if (ascii(b, o + 4, 'acTL')) return null;
		if (ascii(b, o + 4, 'IDAT') || ascii(b, o + 4, 'IEND')) break;
		o += 12 + len;
		if (len > b.length) break;
	}
	return { width: u32be(b, 16), height: u32be(b, 20) };
}

export function jpegDimensions(b: Uint8Array): Dimensions {
	if (b.length < 4 || b[0] !== 0xff || b[1] !== 0xd8) return null;
	let o = 2;
	const limit = Math.min(b.length, 64 * 1024);
	for (let segments = 0; segments < 64 && o + 4 <= limit; segments++) {
		if (b[o] !== 0xff) return null;
		while (b[o + 1] === 0xff && o + 2 < limit) o++; // fill bytes
		const marker = b[o + 1] as number;
		if (marker === 0xd8 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
			o += 2;
			continue;
		}
		if (marker === 0xd9 || marker === 0xda) return null; // end or scan before any frame header
		const len = u16be(b, o + 2);
		if (len < 2) return null;
		const sof =
			marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
		if (sof) {
			if (o + 9 > b.length || len < 8) return null;
			return { height: u16be(b, o + 5), width: u16be(b, o + 7) };
		}
		o += 2 + len;
	}
	return null;
}

/** Reads the size from the first 'VP8 ' or 'VP8L' chunk at or after `from`, skipping the metadata chunks that may come first. */
function firstWebpFrame(b: Uint8Array, from: number): Dimensions {
	let o = from;
	for (let chunks = 0; chunks < 16 && o + 8 <= b.length; chunks++) {
		const size =
			(b[o + 4] as number) |
			((b[o + 5] as number) << 8) |
			((b[o + 6] as number) << 16) |
			((b[o + 7] as number) << 24);
		if (ascii(b, o, 'VP8 ')) {
			if (o + 18 > b.length || b[o + 11] !== 0x9d || b[o + 12] !== 0x01 || b[o + 13] !== 0x2a)
				return null;
			return { width: u16le(b, o + 14) & 0x3fff, height: u16le(b, o + 16) & 0x3fff };
		}
		if (ascii(b, o, 'VP8L')) {
			if (o + 13 > b.length || b[o + 8] !== 0x2f) return null;
			const bits =
				((b[o + 9] as number) |
					((b[o + 10] as number) << 8) |
					((b[o + 11] as number) << 16) |
					((b[o + 12] as number) << 24)) >>>
				0;
			return { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
		}
		if (size < 0 || size > b.length) return null;
		o += 8 + size + (size % 2);
	}
	return null;
}

export function webpDimensions(b: Uint8Array): Dimensions {
	if (b.length < 25 || !ascii(b, 0, 'RIFF') || !ascii(b, 8, 'WEBP')) return null;
	const riff =
		(b[4] as number) |
		((b[5] as number) << 8) |
		((b[6] as number) << 16) |
		((b[7] as number) << 24);
	if (riff + 8 > b.length) return null; // declared longer than the bytes we have
	if (ascii(b, 12, 'VP8 ')) {
		if (b.length < 30) return null;
		// lossy: frame tag (3 bytes), start code 9D 01 2A, then 14-bit width and height
		if (b[23] !== 0x9d || b[24] !== 0x01 || b[25] !== 0x2a) return null;
		return { width: u16le(b, 26) & 0x3fff, height: u16le(b, 28) & 0x3fff };
	}
	if (ascii(b, 12, 'VP8L')) {
		if (b[20] !== 0x2f) return null;
		const bits =
			((b[21] as number) |
				((b[22] as number) << 8) |
				((b[23] as number) << 16) |
				((b[24] as number) << 24)) >>>
			0;
		return { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
	}
	if (ascii(b, 12, 'VP8X')) {
		if (b.length < 30) return null;
		// an animated image is not a preview: its frames multiply what a decoder allocates
		if (((b[20] as number) & 0x02) !== 0) return null;
		const w = ((b[24] as number) | ((b[25] as number) << 8) | ((b[26] as number) << 16)) + 1;
		const h = ((b[27] as number) | ((b[28] as number) << 8) | ((b[29] as number) << 16)) + 1;
		// the canvas is only a claim: the first image chunk after it must say the same size, so a small canvas cannot
		// front a huge frame
		const frame = firstWebpFrame(b, 20 + 10 + (10 % 2));
		if (!frame || frame.width !== w || frame.height !== h) return null;
		return { width: w, height: h };
	}
	return null;
}

/** True only when the bytes are the declared format and their own header says exactly the declared size, within 512. */
export function previewHeaderOk(t: {
	format: v2.ThumbFormat;
	width: number;
	height: number;
	bytes: Uint8Array;
}): boolean {
	const d =
		t.format === v2.THUMB_FORMAT.png
			? pngDimensions(t.bytes)
			: t.format === v2.THUMB_FORMAT.jpeg
				? jpegDimensions(t.bytes)
				: webpDimensions(t.bytes);
	return (
		d !== null &&
		d.width === t.width &&
		d.height === t.height &&
		d.width >= 1 &&
		d.height >= 1 &&
		d.width <= MAX &&
		d.height <= MAX
	);
}
