import { describe, expect, it } from 'vitest';
import { ABUSE_KINDS, docIdFromQuery, isAbuseKind, reportAbuse } from '../src/lib/relay/abuse.ts';

const DOC = 'ab'.repeat(32);

describe('the report link names a document', () => {
	it('reads ?d= as 64 lower-case hex, and nothing else', () => {
		expect(docIdFromQuery(`?d=${DOC}`)).toBe(DOC);
		expect(docIdFromQuery(`?x=1&d=${DOC}&y=2`)).toBe(DOC);
		expect(docIdFromQuery('')).toBeNull();
		expect(docIdFromQuery(`?d=${DOC.toUpperCase()}`)).toBeNull();
		expect(docIdFromQuery(`?d=${DOC}00`)).toBeNull();
		expect(docIdFromQuery(`?d=${DOC.slice(2)}`)).toBeNull();
		expect(docIdFromQuery('?d=')).toBeNull();
		expect(docIdFromQuery(`?d=0x${DOC.slice(2)}`)).toBeNull();
	});
	it('has the four reasons dev-3 asked for', () => {
		expect([...ABUSE_KINDS]).toEqual(['illegal', 'spam', 'phishing', 'other']);
		expect(isAbuseKind('spam')).toBe(true);
		expect(isAbuseKind('hate')).toBe(false);
		expect(isAbuseKind(undefined)).toBe(false);
	});
});

describe('sending the report', () => {
	const send = async (answer: Response | Error, kind = 'phishing' as const) => {
		const seen: { url: string; init: RequestInit }[] = [];
		const f = (async (url: string, init: RequestInit) => {
			seen.push({ url, init });
			if (answer instanceof Error) throw answer;
			return answer;
		}) as unknown as typeof fetch;
		const r = await reportAbuse('https://relay.example/', DOC, kind, f);
		return { r, seen };
	};

	it('posts exactly {docId, kind} as JSON to /v1/abuse, with nothing that identifies the person', async () => {
		const { r, seen } = await send(new Response('{"received":true}', { status: 202 }));
		expect(r).toBe('sent');
		expect(seen.length).toBe(1);
		expect(seen[0]?.url).toBe('https://relay.example/v1/abuse');
		expect(seen[0]?.init.method).toBe('POST');
		expect(JSON.parse(seen[0]?.init.body as string)).toEqual({ docId: DOC, kind: 'phishing' });
		expect(seen[0]?.init.credentials).toBe('omit');
		expect(seen[0]?.init.referrerPolicy).toBe('no-referrer');
		expect(Object.keys((seen[0]?.init.headers ?? {}) as object)).toEqual(['content-type']);
	});

	it('says sent for every answer the relay itself gives: accepted, too often, refused', async () => {
		for (const status of [202, 400, 404, 429])
			expect((await send(new Response('', { status }))).r, String(status)).toBe('sent');
	});

	it('says unreachable when no answer came or the relay failed, so the person can try again', async () => {
		expect((await send(new TypeError('failed to fetch'))).r).toBe('unreachable');
		expect((await send(new Response('', { status: 500 }))).r).toBe('unreachable');
		expect((await send(new Response('', { status: 503 }))).r).toBe('unreachable');
	});

	it('refuses to send something that is not a report', async () => {
		const f = (async () => new Response('', { status: 202 })) as unknown as typeof fetch;
		await expect(reportAbuse('https://r.example', 'nope', 'spam', f)).rejects.toThrow(RangeError);
		await expect(reportAbuse('https://r.example', DOC, 'rude' as never, f)).rejects.toThrow(
			RangeError
		);
	});
});
