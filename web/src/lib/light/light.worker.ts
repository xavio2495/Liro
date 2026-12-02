// Checking block headers off the main thread: signatures of a whole validator set and many proofs take a moment, and the page
// must not freeze. No key reaches this file; it receives the dropped bytes, reads public chain data, and returns the answer.
// The newest verified header is kept in this origin's IndexedDB, so a later visit starts from it.
import { profileFromEnv } from '@liro/envelope';
import { indexedDbCheckpointStore } from '@liro/lightproof';
import type { V2Drop } from '../verify/v2page.ts';
import { asFailure, type LightOutcome, runWithHeaders } from './run.ts';

export interface LightRequest {
	drop: V2Drop;
}
export type LightReply =
	{ ok: true; outcome: LightOutcome } | { ok: false; code: string; message: string };

const env = import.meta.env as Record<string, string | undefined>;

self.onmessage = async (e: MessageEvent<LightRequest>) => {
	try {
		let store: ReturnType<typeof indexedDbCheckpointStore> | undefined;
		try {
			store = indexedDbCheckpointStore();
		} catch {
			store = undefined; // no storage here: every visit starts from the pinned checkpoint
		}
		const outcome = await runWithHeaders(e.data.drop, {
			profile: profileFromEnv({
				LIRO_NETWORK: env.VITE_LIRO_NETWORK,
				LIRO_I_UNDERSTAND_MAINNET: env.VITE_LIRO_I_UNDERSTAND_MAINNET
			}),
			...(store ? { store } : {})
		});
		self.postMessage({ ok: true, outcome } satisfies LightReply);
	} catch (err) {
		const f = asFailure(err);
		self.postMessage({ ok: false, code: f.code, message: f.message } satisfies LightReply);
	}
};
