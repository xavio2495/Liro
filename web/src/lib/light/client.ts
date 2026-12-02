// The page's way to run a header check: one Web Worker per check, ended when it has answered. A browser with no Worker cannot
// run it, and says so; the check is never run in a weaker way instead.
import type { V2Drop } from '../verify/v2page.ts';
import type { LightReply, LightRequest } from './light.worker.ts';
import { LIGHT_COPY, LightCheckFailed, type LightOutcome } from './run.ts';

/** A first check reads a checkpoint header and validator sets; a slow node should not hang the page for ever. */
export const LIGHT_TIMEOUT_MS = 90_000;

export interface WorkerLike {
	postMessage(m: unknown): void;
	terminate(): void;
	onmessage: ((e: MessageEvent<LightReply>) => void) | null;
	onerror: ((e: ErrorEvent) => void) | null;
}

export function checkHeaders(
	drop: V2Drop,
	o: { worker?: () => WorkerLike; timeoutMs?: number } = {}
): Promise<LightOutcome> {
	const make =
		o.worker ??
		(typeof Worker === 'undefined'
			? undefined
			: () =>
					new Worker(new URL('./light.worker.ts', import.meta.url), {
						type: 'module'
					}) as unknown as WorkerLike);
	if (!make) return Promise.reject(new LightCheckFailed('NO_WORKER', LIGHT_COPY.unreachable));
	const worker = make();
	return new Promise<LightOutcome>((resolve, reject) => {
		const end = () => {
			clearTimeout(limit);
			worker.terminate();
		};
		const limit = setTimeout(() => {
			end();
			reject(new LightCheckFailed('TIMEOUT', LIGHT_COPY.unreachable));
		}, o.timeoutMs ?? LIGHT_TIMEOUT_MS);
		worker.onmessage = (e) => {
			end();
			if (e.data.ok) resolve(e.data.outcome);
			else reject(new LightCheckFailed(e.data.code, e.data.message));
		};
		worker.onerror = () => {
			end();
			reject(new LightCheckFailed('WORKER', LIGHT_COPY.unreachable));
		};
		worker.postMessage({ drop } satisfies LightRequest);
	});
}
