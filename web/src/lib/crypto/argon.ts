// The page's way to derive a link secret: in a Web Worker when the browser has one, on the main thread otherwise.
import { v2 } from '@liro/envelope';
import { type DeriveInput, type DeriveReply, runDerive } from './argon-run.ts';

const fail = (r: Extract<DeriveReply, { ok: false }>): never => {
	if ((v2.V2_ERROR_CODES as readonly string[]).includes(r.code))
		throw new v2.V2Error(r.code as v2.V2ErrorCode, r.message);
	throw new Error(r.message);
};

export async function deriveLinkSecretOffThread(input: DeriveInput): Promise<Uint8Array> {
	// a key-only link has no Argon2 run: nothing worth a worker
	if (input.mode === v2.LINK_MODE.key || typeof Worker === 'undefined') {
		const r = runDerive(input);
		return r.ok ? r.secret : fail(r);
	}
	const worker = new Worker(new URL('./argon.worker.ts', import.meta.url), { type: 'module' });
	try {
		const r = await new Promise<DeriveReply>((resolve, reject) => {
			worker.onmessage = (e: MessageEvent<DeriveReply>) => resolve(e.data);
			worker.onerror = (e) => reject(new Error(e.message || 'the key derivation worker failed'));
			worker.postMessage(input);
		});
		return r.ok ? r.secret : fail(r);
	} finally {
		worker.terminate();
	}
}
