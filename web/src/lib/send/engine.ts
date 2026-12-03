// What turns the files the sender chose into the blobs the gateway stores, and into the link. This is the one place
// the real cryptography plugs in after gate G1 (sealing in a worker or through the signer bridge). Until then
// `mockEngine` stands in: it produces blobs of the right shape and size from random bytes, NEVER from the file
// contents, so nothing a person chose is uploaded even to the test double.
import { toBase64Url } from '@liro/gateway-client';
import type { MockLibrary } from '../mock/library.ts';

export interface PickedFile {
	name: string;
	size: number;
	/** The file's media type, when the browser knows it. */
	type?: string;
	/** Last modified, Unix seconds. */
	modified?: number;
	/** The mock engine ignores this on purpose. The real engine streams it through the sealer. */
	read?: () => Promise<Uint8Array>;
	/** The file's bytes in pieces, read as needed: the real engine uses this so a large file is never held whole. */
	stream?: () => AsyncIterable<Uint8Array>;
	/** A small preview of this file for the recipient, made by the page (images); null or absent for none. */
	preview?: () => Promise<import('@liro/envelope').v2.Thumb | null>;
}

export interface SendRequest {
	files: PickedFile[];
	mode: 'link' | 'people';
	people: string[];
	/** A generated passphrase to protect the link, when the sender asked for one. */
	passphrase?: string;
	message?: string;
	ttlDays: number;
	downloadLimit: number | null;
}

/**
 * One encrypted blob to upload. It is read in ranges (an upload part at a time), so it can live on disk: nothing requires
 * the whole blob in memory.
 */
export interface SealedBlob {
	role: 'body' | 'envelope' | 'roster' | 'sidecar';
	size: number;
	/** Bytes `[start, end)`. */
	read(start: number, end: number): Promise<Uint8Array>;
	/** True when the blob already lives in the resume store (it need not be copied there). */
	stored?: boolean;
}

export const memoryBlob = (role: SealedBlob['role'], bytes: Uint8Array): SealedBlob => ({
	role,
	size: bytes.length,
	read: async (start, end) => bytes.slice(start, end)
});

/** Where a sealing engine writes a blob as it produces it. */
export interface BlobWriter {
	append(piece: Uint8Array): Promise<void>;
	finish(): SealedBlob;
}
export interface BlobSpool {
	create(role: SealedBlob['role']): BlobWriter;
}
/** Pieces kept in memory: the fallback for a browser with no usable storage. */
export const memorySpool = (): BlobSpool => ({
	create(role) {
		const pieces: Uint8Array[] = [];
		return {
			async append(p) {
				pieces.push(p.slice());
			},
			finish() {
				const all = new Uint8Array(pieces.reduce((n, p) => n + p.length, 0));
				let o = 0;
				for (const p of pieces) {
					all.set(p, o);
					o += p.length;
				}
				return memoryBlob(role, all);
			}
		};
	}
});

export interface SealedTransfer {
	blobs: SealedBlob[];
	/** The 32-byte secrets the gateway gets only the hashes of. */
	fetchToken: Uint8Array;
	/**
	 * The gateway's verifier for the fetch token, 64 hex (SHA-256 of the token), when the token is not the page's to hash: a
	 * document's member token comes from the document key, which stays in the signer.
	 */
	fetchVerifier?: string;
	deleteToken: Uint8Array;
	/** Lets the sender (and only the sender) ask the relay for download notices; the gateway holds only its hash. */
	watchToken: Uint8Array;
	/**
	 * What the engine needs to record this send later, as plain strings and numbers. It travels with the sealed send (and is
	 * kept with it across a closed tab), so recording never depends on what a particular engine instance remembers.
	 */
	record?: Record<string, string | number>;
	/** `/d/<docId>` (64 lower-case hex, no 0x, as the gateway writes ids) and the fragment that carries the link secret. */
	docId: string;
	fragment: string;
}

export interface Recorded {
	/** Unix seconds from the chain, not the sender's clock. */
	recordedAt: number;
	block: number;
}

export interface RecordContext {
	/** The gateway's id for each uploaded blob, by role. */
	blobIds: Record<string, string>;
	/** Every blob in upload order (the same order as the sealed blobs), for roles that repeat, like sidecars. */
	blobList?: Array<{ role: string; blobId: string }>;
	/** The upload's capability, which registers the document with the gateway. */
	uploadCap?: string;
	/** The people of the send as the screen lists them, for a sealed send that does not name them itself. */
	recipients?: string[];
	/**
	 * Called just before anyone is asked to publish the send. From then on the send may come to be recorded, unless the
	 * engine fails with an error marked `notSent`.
	 */
	publishing?: () => Promise<void>;
}

export interface SendEngine {
	/** True when a sealed send is useless without its `record` data (a saved send that lacks it can never be finished). */
	readonly needsRecord?: boolean;
	/** Whether this engine may finish a send the browser kept; absent means any. */
	canResume?(sealed: SealedTransfer): boolean;
	seal(req: SendRequest, signal?: AbortSignal, spool?: BlobSpool): Promise<SealedTransfer>;
	/** Whether the chain holds exactly this send; absent where there is no chain to ask. */
	onChain?(sealed: SealedTransfer): Promise<boolean>;
	/** Anchor the document on chain (through the sponsor) and wait until the page can read it back. */
	record(sealed: SealedTransfer, signal?: AbortSignal, ctx?: RecordContext): Promise<Recorded>;
}

/** Padme padding (the spec's size classes), copied here only for the mock's sizes. */
export function padme(length: number): number {
	if (length < 2) return length;
	const e = Math.floor(Math.log2(length));
	const s = Math.floor(Math.log2(e)) + 1;
	const mask = 2 ** (e - s) - 1;
	return Math.floor((length + mask) / (mask + 1)) * (mask + 1);
}

const CHUNK = 1 << 20;
export const sizePaddedFor = (plain: number) => {
	const p = padme(Math.max(plain + 64, 16));
	return p + 16 * Math.max(1, Math.ceil(p / CHUNK));
};

function randomBytes(n: number): Uint8Array {
	const out = new Uint8Array(n);
	for (let o = 0; o < n; o += 65_536)
		crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65_536)));
	return out;
}
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const b64url = (b: Uint8Array) =>
	btoa(String.fromCharCode(...b))
		.replace(/\+/g, '-')
		.replace(/\//g, '_')
		.replace(/=+$/, '');

export interface MockEngineOptions {
	/** Largest body the mock will really build; bigger transfers are simulated at this size. */
	maxMockBytes?: number;
	now?: () => number;
	/** Make `record` fail or take long, for the error screens. */
	recordBehaviour?: 'ok' | 'fail';
	recordDelayMs?: number;
	/** Where finished sends are remembered so the download screen can open them. */
	library?: MockLibrary;
}

export function mockEngine(opts: MockEngineOptions = {}): SendEngine {
	const cap = opts.maxMockBytes ?? 8 * 1024 * 1024;
	const now = opts.now ?? (() => Math.floor(Date.now() / 1000));
	const pending = new Map<string, SendRequest>();
	return {
		async seal(req, signal) {
			if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
			const total = req.files.reduce((n, f) => n + f.size, 0);
			const body = Math.min(sizePaddedFor(total), cap);
			const docId = hex(randomBytes(32)); // 64 lower-case hex, no 0x: the form the gateway and the URL use
			const fetchToken = randomBytes(32);
			pending.set(docId, req);
			return {
				blobs: [memoryBlob('body', randomBytes(body)), memoryBlob('envelope', randomBytes(4_096))],
				fetchToken,
				deleteToken: randomBytes(32),
				watchToken: randomBytes(32),
				docId,
				// the demo's link secret is the fetch token itself; the real one derives it from a separate secret
				fragment: `#k=${toBase64Url(fetchToken)}`
			};
		},
		async record(sealed, signal, ctx) {
			if (opts.recordDelayMs) await new Promise((r) => setTimeout(r, opts.recordDelayMs));
			if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
			if (opts.recordBehaviour === 'fail') throw new Error('anchor not confirmed');
			const req = pending.get(sealed.docId);
			const recordedAt = now();
			if (req && opts.library && ctx?.blobIds.body) {
				opts.library.add({
					docId: sealed.docId,
					sender:
						req.mode === 'people'
							? { name: 'Alice', address: 'qor1demoalice0000000000000000000000000000' }
							: null,
					recordedAt,
					availableUntil: recordedAt + req.ttlDays * 86_400,
					files: req.files.map((f) => ({ name: f.name, size: f.size })),
					...(req.message ? { message: req.message } : {}),
					...(req.passphrase ? { passphrase: req.passphrase } : {}),
					bodyBlobId: ctx.blobIds.body,
					fetchToken: toBase64Url(sealed.fetchToken),
					sharedWith:
						req.mode === 'people'
							? Math.max(4, 2 ** Math.ceil(Math.log2(req.people.length || 1)))
							: null
				});
			}
			return { recordedAt, block: 11_200_000 };
		}
	};
}
