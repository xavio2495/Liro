// The app's end of the passkey vault (SPEC-VAULT §7). The vault is a separate static app on its own origin; the page opens it in
// a window of its own (never a frame), says hello, and receives one end of a MessageChannel. A message is believed only from the
// vault's exact origin AND from the window the page itself opened. Every question the vault has is asked in ITS window.
export const PROTOCOL_VERSION = 1;
/** A person may take a while at the vault's prompt and the passkey: longer than the signer's two minutes. */
export const ANSWER_MS = 180_000;
export const HELLO_MS = 20_000;
export const HELLO_RETRY_MS = 250;

export class VaultClientError extends Error {
	constructor(
		readonly code: string,
		message: string
	) {
		super(message);
		this.name = 'VaultClientError';
	}
	/** What the page may show as it is. */
	get userMessage(): string {
		return this.message;
	}
}

export const VAULT_CLIENT_COPY = {
	badOrigin: 'This page was built with a vault address it cannot use, so the vault is off.',
	blocked: 'The browser blocked the vault window. Allow pop-ups for this page and try again.',
	noAnswer: 'The vault window did not answer. Close it and try again.',
	closed: 'The vault window was closed. Nothing was opened.',
	slow: 'The vault did not answer in time. Nothing was opened.'
} as const;

/** The little of a popup window the client needs. */
export interface VaultWindow {
	postMessage(message: unknown, targetOrigin: string): void;
	closed?: boolean;
	close?(): void;
}
export interface VaultClientDeps {
	/** opens the vault's origin in a new window; called synchronously, so a click can open it */
	openWindow(url: string): VaultWindow | null;
	/** where the vault's first answer arrives (`window`) */
	target: Pick<EventTarget, 'addEventListener' | 'removeEventListener'>;
	helloMs?: number;
	retryMs?: number;
	answerMs?: number;
}

/** An exact origin the page may open: https, or plain http on this machine for development. */
export function vaultOriginOk(origin: string): boolean {
	try {
		const u = new URL(origin);
		const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
		return u.origin === origin && (u.protocol === 'https:' || (u.protocol === 'http:' && local));
	} catch {
		return false;
	}
}

export interface VaultClient {
	readonly origin: string;
	request<T = unknown>(req: { type: string } & Record<string, unknown>): Promise<T>;
	close(): void;
}

/** Opens the vault window and connects to it. Rejects with a `VaultClientError` the page can show. */
export function connectVault(origin: string, d: VaultClientDeps): Promise<VaultClient> {
	if (!vaultOriginOk(origin))
		return Promise.reject(new VaultClientError('BAD_ORIGIN', VAULT_CLIENT_COPY.badOrigin));
	const popup = d.openWindow(origin);
	if (!popup) return Promise.reject(new VaultClientError('BLOCKED', VAULT_CLIENT_COPY.blocked));

	return new Promise<VaultClient>((resolve, reject) => {
		let done = false;
		const finish = () => {
			done = true;
			clearInterval(timer);
			clearTimeout(limit);
			d.target.removeEventListener('message', onMessage);
		};
		const onMessage = (e: Event) => {
			const ev = e as MessageEvent;
			if (done || ev.origin !== origin || ev.source !== (popup as unknown)) return;
			const data = ev.data as { type?: unknown; version?: unknown } | null;
			const port = ev.ports?.[0];
			if (data?.type !== 'ready' || data.version !== PROTOCOL_VERSION || !port) return;
			finish();
			resolve(channel(origin, popup, port, d.answerMs ?? ANSWER_MS));
		};
		d.target.addEventListener('message', onMessage);
		const hello = () => {
			if (popup.closed) {
				finish();
				reject(new VaultClientError('CLOSED', VAULT_CLIENT_COPY.closed));
				return;
			}
			popup.postMessage({ type: 'hello', version: PROTOCOL_VERSION }, origin);
		};
		// the vault page loads in its own time: say hello until it answers
		const timer = setInterval(hello, d.retryMs ?? HELLO_RETRY_MS);
		const limit = setTimeout(() => {
			finish();
			popup.close?.();
			reject(new VaultClientError('NO_ANSWER', VAULT_CLIENT_COPY.noAnswer));
		}, d.helloMs ?? HELLO_MS);
		hello();
	});
}

function channel(
	origin: string,
	popup: VaultWindow,
	port: MessagePort,
	answerMs: number
): VaultClient {
	let next = 0;
	let closed = false;
	const waiting = new Map<number, { resolve(v: unknown): void; reject(e: Error): void }>();
	port.onmessage = (m: MessageEvent) => {
		const a = m.data as {
			id?: unknown;
			ok?: unknown;
			result?: unknown;
			code?: unknown;
			message?: unknown;
		} | null;
		if (!a || typeof a.id !== 'number') return;
		const w = waiting.get(a.id);
		if (!w) return;
		waiting.delete(a.id);
		if (a.ok === true) w.resolve(a.result);
		else
			w.reject(
				new VaultClientError(
					typeof a.code === 'string' ? a.code : 'FAILED',
					typeof a.message === 'string' ? a.message.slice(0, 300) : 'the vault refused'
				)
			);
	};
	return {
		origin,
		request<T>(req: { type: string } & Record<string, unknown>): Promise<T> {
			if (closed || popup.closed)
				return Promise.reject(new VaultClientError('CLOSED', VAULT_CLIENT_COPY.closed));
			const id = ++next;
			return new Promise<T>((resolve, reject) => {
				const limit = setTimeout(() => {
					waiting.delete(id);
					reject(new VaultClientError('TIMEOUT', VAULT_CLIENT_COPY.slow));
				}, answerMs);
				waiting.set(id, {
					resolve: (v) => {
						clearTimeout(limit);
						resolve(v as T);
					},
					reject: (e) => {
						clearTimeout(limit);
						reject(e);
					}
				});
				port.postMessage({ id, ...req });
			});
		},
		close() {
			closed = true;
			for (const w of waiting.values())
				w.reject(new VaultClientError('CLOSED', VAULT_CLIENT_COPY.closed));
			waiting.clear();
			port.close();
			popup.close?.();
		}
	};
}
