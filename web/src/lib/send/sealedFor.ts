// The people a sealed send names, as written into it when it was sealed.
import type { SealedTransfer } from './engine.ts';

/** The accounts and names written into a sealed send, if it carries them. */
export function sealedPeople(sealed: SealedTransfer): Array<[string, string]> | null {
	try {
		const v = JSON.parse(String(sealed.record?.sealedFor)) as unknown;
		return Array.isArray(v) &&
			v.every((p) => Array.isArray(p) && typeof p[0] === 'string' && typeof p[1] === 'string')
			? (v as Array<[string, string]>)
			: null;
	} catch {
		return null;
	}
}
