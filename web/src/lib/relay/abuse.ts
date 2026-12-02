// Reporting a link to its host (SPEC-SERVICES §3): a person who got a Liro mail and thinks it is unwanted, a scam or illegal
// can say so. There is no free text and no account: only the document the link names and one of four reasons. The relay's
// answer is the same for a document that exists or not, so the page says thank you whatever the relay answers; what it cannot
// do is say so when the report never arrived.
import { policyFetch } from '@liro/envelope';

export const ABUSE_KINDS = ['illegal', 'spam', 'phishing', 'other'] as const;
export type AbuseKind = (typeof ABUSE_KINDS)[number];

const DOC_ID = /^[0-9a-f]{64}$/;

/** The document a report link names: `?d=<64 hex>`, or null. Anything else in the query is ignored. */
export function docIdFromQuery(search: string): string | null {
	const d = new URLSearchParams(search).get('d');
	return d && DOC_ID.test(d) ? d : null;
}

export const isAbuseKind = (k: unknown): k is AbuseKind =>
	typeof k === 'string' && (ABUSE_KINDS as readonly string[]).includes(k);

/**
 * Sends the report. `sent` for any answer the relay itself gives (accepted, too often, refused: it says the same either way),
 * `unreachable` when no answer came or the relay failed, so the person can try again.
 */
export async function reportAbuse(
	base: string,
	docId: string,
	kind: AbuseKind,
	fetchImpl: typeof fetch = policyFetch()
): Promise<'sent' | 'unreachable'> {
	if (!DOC_ID.test(docId) || !isAbuseKind(kind)) throw new RangeError('not a report');
	try {
		const res = await fetchImpl(`${base.replace(/\/+$/, '')}/v1/abuse`, {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ docId, kind }),
			credentials: 'omit',
			referrerPolicy: 'no-referrer',
			redirect: 'error',
			cache: 'no-store'
		});
		return res.status >= 500 ? 'unreachable' : 'sent';
	} catch {
		return 'unreachable';
	}
}
