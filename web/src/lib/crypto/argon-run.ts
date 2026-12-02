// The part of link-secret derivation that runs inside the worker (and on the main thread where there is no worker). Kept
// free of any worker globals so a test can call it directly.
import { v2 } from '@liro/envelope';

export type DeriveInput = Parameters<typeof v2.deriveLinkSecret>[0];
export type DeriveReply =
	{ ok: true; secret: Uint8Array } | { ok: false; code: string; message: string };

export function runDerive(input: DeriveInput): DeriveReply {
	try {
		return { ok: true, secret: v2.deriveLinkSecret(input) };
	} catch (e) {
		if (v2.isV2Error(e)) return { ok: false, code: e.code, message: e.message };
		return { ok: false, code: 'ERROR', message: e instanceof Error ? e.message : String(e) };
	}
}
