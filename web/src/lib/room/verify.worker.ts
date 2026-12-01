// Runs the public checks off the main thread: hashing a large body takes seconds and would freeze the page.
// No key ever reaches this file; it receives the dropped bytes and the endpoints, and returns the report.
import { type Dropped, type Endpoints, runVerification } from './verify-run.ts';

export interface WorkerRequest {
	dropped: Dropped;
	maxCardAgeMs: number;
	at: Endpoints;
}
export type WorkerReply =
	{ ok: true; report: Awaited<ReturnType<typeof runVerification>> } | { ok: false; error: string };

self.onmessage = async (e: MessageEvent<WorkerRequest>) => {
	try {
		const report = await runVerification(e.data.dropped, e.data.maxCardAgeMs, e.data.at);
		self.postMessage({ ok: true, report } satisfies WorkerReply);
	} catch (err) {
		self.postMessage({
			ok: false,
			error: err instanceof Error ? err.message : String(err)
		} satisfies WorkerReply);
	}
};
