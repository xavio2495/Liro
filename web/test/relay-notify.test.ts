import { describe, expect, it } from 'vitest';
import { httpRelay, mockRelay, RelayError } from '../src/lib/relay/client.ts';
import { NotifyModel, notifyErrors, parseRecipients } from '../src/lib/share/notify.ts';
// the relay's own request parsers: what this page sends must be accepted by the service that receives it
import {
	parseConfirm,
	parseNotify,
	parseVerify,
	parseWatch
} from '../../services/relay/src/validate.ts';

type Call = { url: string; init: RequestInit };
function fakeFetch(answers: Array<{ status: number; body?: unknown } | 'throw'>) {
	const calls: Call[] = [];
	const f = (async (url: string, init: RequestInit) => {
		calls.push({ url, init });
		const a = answers.shift() ?? { status: 204 };
		if (a === 'throw') throw new TypeError('network down');
		return new Response(a.status === 204 ? null : JSON.stringify(a.body ?? {}), {
			status: a.status
		});
	}) as unknown as typeof fetch;
	return { f, calls };
}
const body = (c: Call) => JSON.parse(c.init.body as string);
const WATCH = 'A'.repeat(43);
const BLOB = 'abcdefghijklmnopqrstuvwxyz'.replace(/[01]/g, '');

describe('the relay client sends what the relay accepts, and nothing else', () => {
	it('verify, confirm, notify and watch have the right paths, headers and bodies', async () => {
		const { f, calls } = fakeFetch([
			{ status: 202, body: { sent: true } },
			{ status: 200, body: { senderToken: 'tok', expiresAt: 5 } },
			{ status: 202, body: { accepted: 2 } },
			{ status: 204 }
		]);
		const r = httpRelay('https://relay.example/', f);
		await r.requestCode('Me@Example.com');
		const c = await r.confirm('me@example.com', '123456');
		await r.notify(c.senderToken, {
			recipients: ['a@b.co', 'c@d.co'],
			linkUrl: 'https://app.example/d/' + 'ab'.repeat(32)
		});
		await r.watch(c.senderToken, {
			blobId: BLOB,
			watchToken: WATCH,
			events: ['download', 'expiring']
		});
		expect(calls.map((x) => x.url)).toEqual([
			'https://relay.example/v1/senders/verify',
			'https://relay.example/v1/senders/confirm',
			'https://relay.example/v1/transfers/notify',
			'https://relay.example/v1/watch'
		]);
		for (const x of calls) {
			expect(x.init.method).toBe('POST');
			expect(x.init.credentials).toBe('omit');
			expect(x.init.referrerPolicy).toBe('no-referrer');
		}
		expect((calls[2]?.init.headers as Record<string, string>).authorization).toBe('Bearer tok');
		expect((calls[0]?.init.headers as Record<string, string>).authorization).toBeUndefined();
		// every body passes the relay's own parser
		expect(parseVerify(body(calls[0] as Call)).email).toBe('me@example.com');
		expect(parseConfirm(body(calls[1] as Call)).code).toBe('123456');
		expect(parseNotify(body(calls[2] as Call), 20).mode).toBe('password');
		expect(parseWatch(body(calls[3] as Call)).events).toEqual(['download', 'expiring']);
	});

	it('maps a refusal, a rate limit and a dead network to typed errors', async () => {
		const { f } = fakeFetch([
			{
				status: 429,
				body: { error: { code: 'RATE_LIMITED', message: 'slow down', retryAfter: 60 } }
			},
			'throw'
		]);
		const r = httpRelay('https://relay.example', f);
		await expect(r.requestCode('a@b.co')).rejects.toMatchObject({
			code: 'RATE_LIMITED',
			status: 429,
			retryAfter: 60
		});
		await expect(r.requestCode('a@b.co')).rejects.toMatchObject({ code: 'UNREACHABLE', status: 0 });
	});
});

describe('Notify by email, step by step', () => {
	const mk = (
		relay = mockRelay(),
		over: Partial<ConstructorParameters<typeof NotifyModel>[0]> = {}
	) =>
		({
			relay,
			m: new NotifyModel({
				relay,
				origin: 'https://app.example',
				docId: 'ab'.repeat(32),
				bodyBlobId: BLOB,
				watchToken: WATCH,
				passwordLink: true,
				...over
			})
		}) as const;

	it('the whole path: address, code, recipients; the mailed address has no fragment and no secret', async () => {
		const { relay, m } = mk();
		await m.sendCode(' Me@Example.com ');
		expect(m.state).toMatchObject({ step: 'code', email: 'me@example.com', error: null });
		await m.confirm('000000');
		expect(m.state.step).toBe('recipients');
		await m.notify('a@b.co, C@D.co;\n a@b.co', true);
		expect(m.state).toMatchObject({ step: 'sent', accepted: 2, watching: true, error: null });
		expect(relay.sent).toEqual([
			{ recipients: ['a@b.co', 'c@d.co'], linkUrl: `https://app.example/d/${'ab'.repeat(32)}` }
		]);
		expect(relay.sent[0]?.linkUrl).not.toMatch(/[#?]/);
		expect(relay.watches).toEqual([{ blobId: BLOB, events: ['download', 'expiring'] }]);
	});

	it('a link without a password cannot be mailed; a wrong code, no recipients and too many are said plainly', async () => {
		const a = mk(undefined, { passwordLink: false });
		await a.m.sendCode('me@example.com');
		expect(a.m.state.error).toBe(notifyErrors.notPassword);
		expect(a.m.state.step).toBe('email');

		const { m } = mk();
		await m.sendCode('me@example.com');
		await m.confirm('111111');
		expect(m.state).toMatchObject({ step: 'code', error: notifyErrors.badCode });
		await m.confirm('000000');
		await m.notify('  ', false);
		expect(m.state.error).toBe(notifyErrors.noRecipients);
		await m.notify(Array.from({ length: 21 }, (_, i) => `u${i}@x.co`).join(','), false);
		expect(m.state.error).toBe(notifyErrors.tooMany(20));
		expect(m.state.step).toBe('recipients');
	});

	it('a relay that is down or limiting says so and never blocks anything else', async () => {
		const down = mk(mockRelay({ failWith: new RelayError('UNREACHABLE', 'x', 0) }));
		await down.m.sendCode('me@example.com');
		expect(down.m.state.error).toBe(notifyErrors.unreachable);
		const slow = mk(mockRelay({ failWith: new RelayError('RATE_LIMITED', 'x', 429) }));
		await slow.m.sendCode('me@example.com');
		expect(slow.m.state.error).toBe(notifyErrors.limited);
	});

	it('if the download notices cannot be set up, the mails have still gone out', async () => {
		const relay = mockRelay();
		const failingWatch = {
			...relay,
			watch: async () => {
				throw new RelayError('X', 'x', 500);
			},
			notify: relay.notify,
			requestCode: relay.requestCode,
			confirm: relay.confirm
		};
		const { m } = mk(failingWatch as typeof relay);
		await m.sendCode('me@example.com');
		await m.confirm('000000');
		await m.notify('a@b.co', true);
		expect(m.state).toMatchObject({ step: 'sent', accepted: 1, watching: false });
	});

	it('recipient parsing splits on commas, semicolons and whitespace, lower-cases and removes repeats', () => {
		expect(parseRecipients('A@b.co,\n c@d.co ; a@B.co')).toEqual(['a@b.co', 'c@d.co']);
		expect(parseRecipients('')).toEqual([]);
	});
});
