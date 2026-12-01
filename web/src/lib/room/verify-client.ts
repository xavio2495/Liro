// The page's way to run a verification: in a Web Worker when the browser has one, on the main thread otherwise.
import type { VerifyReport } from '@liro/envelope';
import { CONFIG } from './config.ts';
import { type Dropped, runVerification } from './verify-run.ts';
import type { WorkerReply, WorkerRequest } from './verify.worker.ts';

export async function verifyInWorker(
	dropped: Dropped,
	maxCardAgeMs: number
): Promise<VerifyReport> {
	const at = { evmRpc: CONFIG.evmRpc, rest: CONFIG.rest, contract: CONFIG.contract };
	if (typeof Worker === 'undefined') return runVerification(dropped, maxCardAgeMs, at);
	const worker = new Worker(new URL('./verify.worker.ts', import.meta.url), { type: 'module' });
	try {
		return await new Promise<VerifyReport>((resolve, reject) => {
			worker.onmessage = (e: MessageEvent<WorkerReply>) =>
				e.data.ok ? resolve(e.data.report) : reject(new Error(e.data.error));
			worker.onerror = (e) => reject(new Error(e.message || 'the verification worker failed'));
			worker.postMessage({ dropped, maxCardAgeMs, at } satisfies WorkerRequest);
		});
	} finally {
		worker.terminate();
	}
}
