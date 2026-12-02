// A browser File in pieces, read one slice at a time, so a multi-GB file is never in memory whole. `slice().arrayBuffer()`
// works in every browser the page supports (a ReadableStream is not async-iterable everywhere).
export const PIECE = 4 * 1024 * 1024;

export function filePieces(f: Blob, piece = PIECE): () => AsyncIterable<Uint8Array> {
	return async function* () {
		for (let o = 0; o < f.size; o += piece)
			yield new Uint8Array(await f.slice(o, Math.min(f.size, o + piece)).arrayBuffer());
	};
}
