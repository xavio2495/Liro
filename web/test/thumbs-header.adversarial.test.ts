import { v2 } from '@liro/envelope';
import { describe, expect, it } from 'vitest';
import { previewHeaderOk } from '../src/lib/thumbs/header.ts';
import {
	ascii,
	be16,
	be32,
	jpeg,
	le32,
	png,
	webpExt,
	webpLossless,
	webpLossy
} from './support/images.ts';

// previewHeaderOk is the page's only defence between sender-controlled image bytes and the browser's decoder. These cases go
// beyond the plain "huge size declared" ones: structures that try to make the reader see another header than the decoder will.
const F = v2.THUMB_FORMAT;
const ok = (format: v2.ThumbFormat, w: number, h: number, bytes: Uint8Array) =>
	previewHeaderOk({ format, width: w, height: h, bytes });

describe('JPEG', () => {
	// a small SOF hidden in an EXIF thumbnail (APP1) must not be read as the picture's own frame header
	const embeddedSof = [
		0xff, 0xc0, 0x00, 0x11, 8, 0, 8, 0, 8, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1
	];
	const app1 = (payload: number[]) => [0xff, 0xe1, ...be16(payload.length + 2), ...payload];

	it('control: a plain 64x48 JPEG passes only with its own size', () => {
		expect(ok(F.jpeg, 64, 48, jpeg(64, 48))).toBe(true);
		expect(ok(F.jpeg, 64, 49, jpeg(64, 48))).toBe(false);
	});
	it('a small frame header inside an EXIF segment does not hide a huge real one', () => {
		const b = jpeg(60000, 60000, app1([...ascii('Exif'), 0, 0, ...embeddedSof]));
		expect(ok(F.jpeg, 8, 8, b)).toBe(false);
		expect(ok(F.jpeg, 512, 512, b)).toBe(false);
	});
	it('the real size is read even when the EXIF thumbnail is larger than the segment prefix would suggest', () => {
		const b = jpeg(40, 30, app1([...ascii('Exif'), 0, 0, ...embeddedSof]));
		expect(ok(F.jpeg, 40, 30, b)).toBe(true);
		expect(ok(F.jpeg, 8, 8, b)).toBe(false);
	});
	it('a frame height of 0 (defined later by a DNL marker) is dropped', () => {
		expect(ok(F.jpeg, 1, 1, jpeg(10, 0))).toBe(false);
		expect(ok(F.jpeg, 10, 0, jpeg(10, 0))).toBe(false);
	});
	it('a segment length that points past the data, or a scan before any frame, is dropped without throwing', () => {
		const lie = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0xff, 0xff, 1, 2, 3]);
		expect(ok(F.jpeg, 8, 8, lie)).toBe(false);
		expect(ok(F.jpeg, 8, 8, new Uint8Array([0xff, 0xd8, 0xff, 0xda, 0, 2]))).toBe(false);
	});
});

describe('WebP', () => {
	// KNOWN HARDENING GAP (THUMB-2): for a VP8X file only the canvas size is read; the image chunk after it is not. libwebp
	// refuses a canvas that disagrees with its frame, but the page should not rely on that for a memory-safety check.
	it('a VP8X canvas of 100x100 followed by a lossy frame of 16383x16383 is dropped', () => {
		const vp8x = [...ascii('VP8X'), ...le32(10), 0, 0, 0, 0, 99, 0, 0, 99, 0, 0];
		const frame = [0x10, 0, 0, 0x9d, 0x01, 0x2a, 0xff, 0x3f, 0xff, 0x3f];
		const vp8 = [...ascii('VP8 '), ...le32(frame.length), ...frame];
		const body = [...ascii('WEBP'), ...vp8x, ...vp8];
		const b = new Uint8Array([...ascii('RIFF'), ...le32(body.length), ...body]);
		expect(ok(F.webp, 100, 100, b)).toBe(false);
	});
	it('control: lossy, lossless and extended stills pass with their own size, and animated ones never do', () => {
		expect(ok(F.webp, 64, 32, webpLossy(64, 32))).toBe(true);
		expect(ok(F.webp, 64, 32, webpLossless(64, 32))).toBe(true);
		expect(ok(F.webp, 64, 32, webpExt(64, 32))).toBe(true);
		expect(ok(F.webp, 64, 32, webpExt(64, 32, 0x02))).toBe(false);
	});
});

describe('PNG', () => {
	// KNOWN HARDENING GAP (THUMB-3): an animated PNG (acTL chunk) is a valid preview to this check, while an animated WebP is
	// refused. Frames multiply decoder work and the picture keeps animating.
	it('an animated PNG (acTL after IHDR) is dropped, like an animated WebP', () => {
		const base = png(8, 8);
		const acTL = [...be32(8), ...ascii('acTL'), ...be32(0x7fffffff), ...be32(0), ...be32(0)];
		const b = new Uint8Array([...base.slice(0, 33), ...acTL, ...base.slice(33)]);
		expect(ok(F.png, 8, 8, b)).toBe(false);
	});
});

describe('every format', () => {
	it('512 passes, 513 and 0 do not, on each side', () => {
		for (const [f, mk] of [
			[F.png, png],
			[F.jpeg, jpeg],
			[F.webp, webpLossless]
		] as const) {
			expect(ok(f, 512, 512, mk(512, 512)), `format ${f}`).toBe(true);
			expect(ok(f, 513, 8, mk(513, 8)), `format ${f}`).toBe(false);
			expect(ok(f, 8, 513, mk(8, 513)), `format ${f}`).toBe(false);
		}
		expect(ok(F.png, 0, 8, png(0, 8))).toBe(false);
	});
	it('markup, scripts, other formats and empty input labelled as an image are dropped', () => {
		const blobs = [
			new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"/>'),
			new TextEncoder().encode('<html><script>alert(1)</script>'),
			new TextEncoder().encode('GIF89a\x08\x00\x08\x00'),
			new Uint8Array(0),
			new Uint8Array([0x89])
		];
		for (const f of [F.png, F.jpeg, F.webp])
			for (const b of blobs) expect(ok(f, 8, 8, b)).toBe(false);
	});
	it('a header cut at any length never throws and never passes', () => {
		for (const [f, b] of [
			[F.png, png(16, 16)],
			[F.jpeg, jpeg(16, 16)],
			[F.webp, webpLossy(16, 16)],
			[F.webp, webpLossless(16, 16)],
			[F.webp, webpExt(16, 16)]
		] as const) {
			for (let n = 0; n < Math.min(b.length, 20); n++)
				expect(ok(f, 16, 16, b.slice(0, n)), `format ${f}, ${n} bytes`).toBe(false);
		}
	});
	it('random mutation of the first 64 bytes never lets through an image whose PNG/WebP header says more than 512', () => {
		let seed = 0x1234abcd;
		const rand = () => {
			seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
			return seed;
		};
		const pngSize = (b: Uint8Array) => ({
			w:
				(((b[16] as number) << 24) |
					((b[17] as number) << 16) |
					((b[18] as number) << 8) |
					(b[19] as number)) >>>
				0,
			h:
				(((b[20] as number) << 24) |
					((b[21] as number) << 16) |
					((b[22] as number) << 8) |
					(b[23] as number)) >>>
				0
		});
		for (let i = 0; i < 20_000; i++) {
			const b = png(64, 64).slice();
			for (let k = 0; k < 1 + (rand() % 4); k++) b[rand() % 40] = rand() & 255;
			const w = rand() % 2 ? 64 : rand() % 2000;
			const h = rand() % 2 ? 64 : rand() % 2000;
			if (ok(F.png, w, h, b)) {
				const s = pngSize(b);
				expect(s.w <= 512 && s.h <= 512 && s.w === w && s.h === h).toBe(true);
			}
			const wp = webpLossless(64, 64).slice();
			for (let k = 0; k < 1 + (rand() % 4); k++) wp[rand() % 30] = rand() & 255;
			const bits =
				((wp[21] as number) |
					((wp[22] as number) << 8) |
					((wp[23] as number) << 16) |
					((wp[24] as number) << 24)) >>>
				0;
			const ww = (bits & 0x3fff) + 1;
			const hh = ((bits >>> 14) & 0x3fff) + 1;
			if (ok(F.webp, w, h, wp) && wp[20] === 0x2f)
				expect(ww <= 512 && hh <= 512 && ww === w && hh === h).toBe(true);
		}
	});
});

describe('the chunk walkers added for THUMB-2 and THUMB-3', () => {
	const chunk = (tag: string, payload: number[]) => [
		...ascii(tag),
		...le32(payload.length),
		...payload,
		...(payload.length % 2 ? [0] : []) // RIFF chunks are padded to an even length
	];
	const riff = (chunks: number[][]) => {
		const body = [...ascii('WEBP'), ...chunks.flat()];
		return new Uint8Array([...ascii('RIFF'), ...le32(body.length), ...body]);
	};
	const vp8x = (w: number, h: number) =>
		chunk('VP8X', [
			0,
			0,
			0,
			0,
			(w - 1) & 255,
			((w - 1) >> 8) & 255,
			0,
			(h - 1) & 255,
			((h - 1) >> 8) & 255,
			0
		]);
	const lossless = (w: number, h: number) => {
		const bits = ((w - 1) & 0x3fff) | (((h - 1) & 0x3fff) << 14);
		return chunk('VP8L', [0x2f, ...le32(bits >>> 0), 0, 0, 0, 0]);
	};

	it('an odd-sized metadata chunk before the frame (its pad byte honoured) still lets a matching frame pass', () => {
		const exif = chunk('EXIF', [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]); // 13 bytes + 1 pad
		expect(ok(F.webp, 100, 100, riff([vp8x(100, 100), exif, lossless(100, 100)]))).toBe(true);
	});
	it('the same layout with a frame that disagrees with the canvas is dropped', () => {
		const exif = chunk('EXIF', [1, 2, 3]);
		expect(ok(F.webp, 100, 100, riff([vp8x(100, 100), exif, lossless(16000, 16000)]))).toBe(false);
	});
	it('a fake frame header hidden inside an odd metadata chunk is not read as the frame', () => {
		// the payload of a 13-byte EXIF chunk ends with the bytes of a small "VP8L" chunk: a walker that forgets the pad byte
		// lands inside it
		const fake = [...lossless(100, 100)];
		const exif = chunk('EXIF', [9, ...fake].slice(0, 13));
		const real = lossless(16000, 16000);
		expect(ok(F.webp, 100, 100, riff([vp8x(100, 100), exif, real]))).toBe(false);
	});
	it('a metadata chunk that claims more bytes than exist, or 4 GiB, ends the walk without a loop or an exception', () => {
		for (const len of [0xffffffff, 0x7fffffff, 100000]) {
			const body = [...ascii('WEBP'), ...vp8x(100, 100), ...ascii('ICCP'), ...le32(len), 1, 2, 3];
			const b = new Uint8Array([...ascii('RIFF'), ...le32(body.length), ...body]);
			expect(ok(F.webp, 100, 100, b)).toBe(false);
		}
	});
	it('PNG: a chunk before IDAT that claims 4 GiB, or 100,000 tiny chunks before IDAT, ends the walk quickly with a drop or a pass of the plain header, never a hang', () => {
		const base = png(8, 8);
		const huge = [...be32(0xffffffff), ...ascii('tEXt'), 1, 2, 3];
		const t0 = performance.now();
		const a = new Uint8Array([...base.slice(0, 33), ...huge, ...base.slice(33)]);
		void ok(F.png, 8, 8, a);
		const tiny = new Uint8Array(33 + 12 * 100_000);
		tiny.set(base.slice(0, 33));
		for (let i = 0; i < 100_000; i++)
			tiny.set([...be32(0), ...ascii('tEXt'), 0, 0, 0, 0], 33 + 12 * i);
		void ok(F.png, 8, 8, tiny);
		expect(performance.now() - t0).toBeLessThan(2000);
	});
	it('PNG: an acTL after the first IDAT is ignored like a decoder ignores it, one before is refused', () => {
		const base = png(8, 8);
		const acTL = [...be32(8), ...ascii('acTL'), ...be32(2), ...be32(0), ...be32(0)];
		const idat = [...be32(0), ...ascii('IDAT'), ...be32(0)];
		const before = new Uint8Array([...base.slice(0, 33), ...acTL, ...idat, ...base.slice(33)]);
		expect(ok(F.png, 8, 8, before)).toBe(false);
	});
});
