import { describe, expect, it } from 'vitest';
import {
	ascii,
	be16,
	be32,
	jpeg,
	png,
	webpExt,
	webpLossless,
	webpLossy
} from './support/images.ts';
import {
	jpegDimensions,
	pngDimensions,
	previewHeaderOk,
	webpDimensions
} from '../src/lib/thumbs/header.ts';

describe('reading the declared size from the image header', () => {
	it('PNG', () => {
		expect(pngDimensions(png(320, 200))).toEqual({ width: 320, height: 200 });
		expect(pngDimensions(png(60000, 60000))).toEqual({ width: 60000, height: 60000 });
		const notFirst = png(10, 10);
		notFirst.set(ascii('tEXt'), 12); // IHDR must be the first chunk
		expect(pngDimensions(notFirst)).toBeNull();
		expect(pngDimensions(new Uint8Array(10))).toBeNull();
	});
	it('an animated PNG is refused, a plain one is not', () => {
		const apng = png(100, 100);
		const withActl = new Uint8Array([
			...apng.subarray(0, 33),
			...be32(8),
			...ascii('acTL'),
			0,
			0,
			0,
			2,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			...apng.subarray(33)
		]);
		expect(pngDimensions(withActl)).toBeNull();
		expect(pngDimensions(apng)).toEqual({ width: 100, height: 100 });
	});
	it('JPEG, including a frame header after other segments', () => {
		expect(jpegDimensions(jpeg(512, 300))).toEqual({ width: 512, height: 300 });
		expect(jpegDimensions(jpeg(65535, 65535))).toEqual({ width: 65535, height: 65535 });
		const comment = [0xff, 0xfe, ...be16(6), 1, 2, 3, 4];
		expect(jpegDimensions(jpeg(100, 50, comment))).toEqual({ width: 100, height: 50 });
		const scanFirst = new Uint8Array([
			0xff,
			0xd8,
			0xff,
			0xda,
			...be16(12),
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0,
			0
		]);
		expect(jpegDimensions(scanFirst)).toBeNull(); // a scan before any frame header
		expect(jpegDimensions(new Uint8Array([0xff, 0xd8]))).toBeNull();
		expect(jpegDimensions(new Uint8Array(100))).toBeNull();
	});
	it('WebP: lossy, lossless, extended, and not animated', () => {
		expect(webpDimensions(webpLossy(480, 270))).toEqual({ width: 480, height: 270 });
		expect(webpDimensions(webpLossy(16383, 16383))).toEqual({ width: 16383, height: 16383 });
		expect(webpDimensions(webpLossless(1, 1))).toEqual({ width: 1, height: 1 });
		expect(webpDimensions(webpLossless(512, 512))).toEqual({ width: 512, height: 512 });
		expect(webpDimensions(webpExt(300, 200))).toEqual({ width: 300, height: 200 });
		expect(webpDimensions(webpExt(300, 200, 0x02))).toBeNull(); // animation flag
		expect(webpDimensions(webpExt(100, 100, 0, [16383, 16383]))).toBeNull(); // a small canvas in front of a huge frame
		expect(webpDimensions(webpExt(100, 100, 0, [101, 100]))).toBeNull(); // a frame that disagrees by a pixel
		const longer = webpLossy(10, 10);
		new DataView(longer.buffer).setUint32(4, 99_999, true);
		expect(webpDimensions(longer)).toBeNull();
	});
});

describe('which previews may become an image on the page', () => {
	const ok = (format: 1 | 2 | 3, width: number, height: number, bytes: Uint8Array) =>
		previewHeaderOk({ format, width, height, bytes });
	it('accepts a header that matches the declaration within 512', () => {
		expect(ok(3, 320, 200, png(320, 200))).toBe(true);
		expect(ok(2, 512, 512, jpeg(512, 512))).toBe(true);
		expect(ok(1, 1, 1, webpLossless(1, 1))).toBe(true);
		expect(ok(1, 480, 270, webpLossy(480, 270))).toBe(true);
	});
	it('refuses a gigapixel header behind a small declaration, whatever the format', () => {
		expect(ok(3, 320, 200, png(60000, 60000))).toBe(false);
		expect(ok(3, 60000, 60000, png(60000, 60000))).toBe(false); // honest but over 512
		expect(ok(2, 320, 200, jpeg(65535, 65535))).toBe(false);
		expect(ok(1, 320, 200, webpLossy(16383, 16383))).toBe(false);
		expect(ok(1, 320, 200, webpLossless(16384, 16384))).toBe(false);
	});
	it('refuses bytes that are not the declared format, and a header that disagrees by one pixel', () => {
		expect(ok(2, 320, 200, png(320, 200))).toBe(false); // a PNG labelled JPEG
		expect(ok(3, 320, 200, jpeg(320, 200))).toBe(false);
		expect(ok(1, 320, 200, png(320, 200))).toBe(false);
		expect(
			ok(
				3,
				320,
				200,
				new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><script>1</script></svg>')
			)
		).toBe(false);
		expect(ok(3, 320, 200, png(321, 200))).toBe(false);
		expect(ok(3, 320, 200, png(320, 201))).toBe(false);
		expect(ok(3, 320, 200, new Uint8Array(0))).toBe(false);
	});
});
