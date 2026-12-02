// Hand-built image headers for the preview tests: only the container's header is real, which is all the page reads.
export const be32 = (n: number) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
export const be16 = (n: number) => [(n >> 8) & 255, n & 255];
export const le32 = (n: number) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
export const ascii = (s: string) => [...s].map((c) => c.charCodeAt(0));

export const png = (w: number, h: number) =>
	new Uint8Array([
		0x89,
		0x50,
		0x4e,
		0x47,
		0x0d,
		0x0a,
		0x1a,
		0x0a,
		...be32(13),
		...ascii('IHDR'),
		...be32(w),
		...be32(h),
		8,
		6,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		...be32(0),
		...ascii('IEND'),
		0,
		0,
		0,
		0
	]);
export const jpeg = (w: number, h: number, extra: number[] = []) =>
	new Uint8Array([
		0xff,
		0xd8,
		0xff,
		0xe0,
		...be16(16),
		...ascii('JFIF'),
		0,
		1,
		1,
		0,
		0,
		1,
		0,
		1,
		0,
		0,
		...extra,
		0xff,
		0xc0,
		...be16(17),
		8,
		...be16(h),
		...be16(w),
		3,
		1,
		0x22,
		0,
		2,
		0x11,
		1,
		3,
		0x11,
		1,
		0xff,
		0xda,
		...be16(12),
		3,
		1,
		0,
		2,
		0x11,
		3,
		0x11,
		0,
		63,
		0,
		0xff,
		0xd9
	]);
export const webpLossy = (w: number, h: number) => {
	const chunk = [
		0,
		0,
		0,
		0x9d,
		0x01,
		0x2a,
		w & 255,
		(w >> 8) & 0x3f,
		h & 255,
		(h >> 8) & 0x3f,
		0,
		0
	];
	const body = [...ascii('WEBP'), ...ascii('VP8 '), ...le32(chunk.length), ...chunk];
	return new Uint8Array([...ascii('RIFF'), ...le32(body.length), ...body]);
};
export const webpLossless = (w: number, h: number) => {
	const bits = ((w - 1) & 0x3fff) | (((h - 1) & 0x3fff) << 14);
	const chunk = [0x2f, ...le32(bits >>> 0), 0, 0, 0, 0];
	const body = [...ascii('WEBP'), ...ascii('VP8L'), ...le32(chunk.length), ...chunk];
	return new Uint8Array([...ascii('RIFF'), ...le32(body.length), ...body]);
};
export const webpExt = (w: number, h: number, flags = 0, frame: [number, number] = [w, h]) => {
	const canvas = [
		flags,
		0,
		0,
		0,
		(w - 1) & 255,
		((w - 1) >> 8) & 255,
		((w - 1) >> 16) & 255,
		(h - 1) & 255,
		((h - 1) >> 8) & 255,
		((h - 1) >> 16) & 255
	];
	const bits = ((frame[0] - 1) & 0x3fff) | (((frame[1] - 1) & 0x3fff) << 14);
	const lossless = [0x2f, ...le32(bits >>> 0), 0, 0, 0, 0];
	const body = [
		...ascii('WEBP'),
		...ascii('VP8X'),
		...le32(canvas.length),
		...canvas,
		...ascii('VP8L'),
		...le32(lossless.length),
		...lossless
	];
	return new Uint8Array([...ascii('RIFF'), ...le32(body.length), ...body]);
};

/** A valid WebP header of the given size, padded with zero bytes to `total` bytes. */
export const webpOfSize = (w: number, h: number, total: number): Uint8Array => {
	const head = webpLossless(w, h);
	const out = new Uint8Array(Math.max(total, head.length));
	out.set(head);
	return out;
};
