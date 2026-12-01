// What turns the files the sender chose into the blobs the gateway stores, and into the link. This is the one place
// the real cryptography plugs in after gate G1 (sealing in a worker or through the signer bridge). Until then
// `mockEngine` stands in: it produces blobs of the right shape and size from random bytes, NEVER from the file
// contents, so nothing a person chose is uploaded even to the test double.
import type { InitBlob as GatewayInitBlob } from '@liro/gateway/api';

export interface PickedFile {
	name: string;
	size: number;
	/** The mock engine ignores this on purpose. The real engine streams it through the sealer. */
	read?: () => Promise<Uint8Array>;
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

export interface SealedBlob {
	role: 'body' | 'envelope' | 'roster';
	bytes: Uint8Array;
}

export interface SealedTransfer {
	blobs: SealedBlob[];
	/** The 32-byte secrets the gateway gets only the hashes of. */
	fetchToken: Uint8Array;
	deleteToken: Uint8Array;
	/** `/d/<docId>` (64 lower-case hex, no 0x, as the gateway writes ids) and the fragment that carries the link secret. */
	docId: string;
	fragment: string;
}

export interface Recorded {
	/** Unix seconds from the chain, not the sender's clock. */
	recordedAt: number;
	block: number;
}

export interface SendEngine {
	seal(req: SendRequest, signal?: AbortSignal): Promise<SealedTransfer>;
	/** Anchor the document on chain (through the sponsor) and wait until the page can read it back. */
	record(sealed: SealedTransfer, signal?: AbortSignal): Promise<Recorded>;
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
}

export function mockEngine(opts: MockEngineOptions = {}): SendEngine {
	const cap = opts.maxMockBytes ?? 8 * 1024 * 1024;
	const now = opts.now ?? (() => Math.floor(Date.now() / 1000));
	return {
		async seal(req, signal) {
			if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
			const total = req.files.reduce((n, f) => n + f.size, 0);
			const body = Math.min(sizePaddedFor(total), cap);
			const docId = hex(randomBytes(32)); // 64 lower-case hex, no 0x: the form the gateway and the URL use
			return {
				blobs: [
					{ role: 'body', bytes: randomBytes(body) },
					{ role: 'envelope', bytes: randomBytes(4_096) }
				],
				fetchToken: randomBytes(32),
				deleteToken: randomBytes(32),
				docId,
				fragment: `#k=${b64url(randomBytes(32))}`
			};
		},
		async record(_sealed, signal) {
			if (opts.recordDelayMs) await new Promise((r) => setTimeout(r, opts.recordDelayMs));
			if (signal?.aborted) throw signal.reason ?? new Error('cancelled');
			if (opts.recordBehaviour === 'fail') throw new Error('anchor not confirmed');
			return { recordedAt: now(), block: 11_200_000 };
		}
	};
}

export type { GatewayInitBlob };
