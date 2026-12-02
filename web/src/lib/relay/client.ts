// The page's side of the relay (email notices): prove an address with a code, mail a document address to recipients, and
// ask for download notices. The relay is best effort: nothing the page does depends on it, and the link can always be copied.
// The relay is never given a key: it receives `/d/<docId>` for a password link and nothing from the fragment.
import { policyFetch } from '@liro/envelope';

export interface RelayClient {
	/** Mails a 6-digit code to the address (the same answer whether or not the address exists). */
	requestCode(email: string): Promise<void>;
	confirm(email: string, code: string): Promise<{ senderToken: string; expiresAt: number }>;
	notify(
		senderToken: string,
		req: { recipients: string[]; linkUrl: string }
	): Promise<{ accepted: number }>;
	watch(
		senderToken: string,
		req: { blobId: string; watchToken: string; events: Array<'download' | 'expiring'> }
	): Promise<void>;
}

export class RelayError extends Error {
	constructor(
		readonly code: string,
		message: string,
		readonly status: number,
		readonly retryAfter?: number
	) {
		super(message);
		this.name = 'RelayError';
	}
}

export function httpRelay(base: string, fetchImpl: typeof fetch = policyFetch()): RelayClient {
	const root = base.replace(/\/+$/, '');
	async function call<T>(path: string, body: unknown, token?: string): Promise<T> {
		let res: Response;
		try {
			res = await fetchImpl(`${root}${path}`, {
				method: 'POST',
				headers: {
					'content-type': 'application/json',
					...(token ? { authorization: `Bearer ${token}` } : {})
				},
				body: JSON.stringify(body),
				cache: 'no-store',
				referrerPolicy: 'no-referrer',
				credentials: 'omit'
			});
		} catch {
			throw new RelayError('UNREACHABLE', 'the relay did not answer', 0);
		}
		if (res.status === 204) return undefined as T;
		let json: unknown;
		try {
			json = await res.json();
		} catch {
			json = undefined;
		}
		if (!res.ok) {
			const e = (
				json as { error?: { code?: string; message?: string; retryAfter?: number } } | undefined
			)?.error;
			throw new RelayError(
				e?.code ?? 'ERROR',
				e?.message ?? 'the relay refused',
				res.status,
				e?.retryAfter
			);
		}
		return json as T;
	}
	return {
		async requestCode(email) {
			await call('/v1/senders/verify', { email });
		},
		confirm: (email, code) =>
			call<{ senderToken: string; expiresAt: number }>('/v1/senders/confirm', { email, code }),
		notify: (token, req) =>
			call<{ accepted: number }>('/v1/transfers/notify', { ...req, mode: 'password' }, token),
		async watch(token, req) {
			await call('/v1/watch', req, token);
		}
	};
}

/** An in-memory relay for the demo and tests: the code is always 000000 and nothing is mailed. */
export function mockRelay(opts: { failWith?: RelayError } = {}): RelayClient & {
	sent: Array<{ recipients: string[]; linkUrl: string }>;
	watches: Array<{ blobId: string; events: string[] }>;
} {
	const sent: Array<{ recipients: string[]; linkUrl: string }> = [];
	const watches: Array<{ blobId: string; events: string[] }> = [];
	const tokens = new Set<string>();
	const guard = () => {
		if (opts.failWith) throw opts.failWith;
	};
	return {
		sent,
		watches,
		async requestCode(email) {
			guard();
			if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))
				throw new RelayError('BAD_REQUEST', 'email address is not valid', 400);
		},
		async confirm(_email, code) {
			guard();
			if (code !== '000000') throw new RelayError('BAD_CODE', 'that code is not right', 400);
			const t = crypto.randomUUID();
			tokens.add(t);
			return { senderToken: t, expiresAt: Math.floor(Date.now() / 1000) + 30 * 86_400 };
		},
		async notify(token, req) {
			guard();
			if (!tokens.has(token)) throw new RelayError('UNAUTHORIZED', 'verify your email first', 401);
			sent.push({ recipients: [...req.recipients], linkUrl: req.linkUrl });
			return { accepted: req.recipients.length };
		},
		async watch(token, req) {
			guard();
			if (!tokens.has(token)) throw new RelayError('UNAUTHORIZED', 'verify your email first', 401);
			watches.push({ blobId: req.blobId, events: [...req.events] });
		}
	};
}
