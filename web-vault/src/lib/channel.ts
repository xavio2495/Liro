// The vault's door in the browser (SPEC-VAULT §7): the first `hello` is checked by origin and by source; if it passes, the vault
// makes a MessageChannel and hands the app one end. Everything after travels on that channel, one request at a time (an
// approval is a modal question: two cannot be asked at once). A message that fails any check gets no answer at all.
import { acceptHello, parseRequest, PROTOCOL_VERSION } from './messages.ts';
import type { VaultService } from './service.ts';

export interface DoorOptions {
	/** the one origin the vault was built to serve; absent means the door is shut */
	appOrigin: string | undefined;
	/** the window that opened the vault (`window.opener`); null means nobody opened it, so the door is shut */
	opener: unknown;
	service: VaultService;
	target: Pick<EventTarget, 'addEventListener' | 'removeEventListener'>;
}

/** Starts listening. Returns a function that stops and closes any open channel. */
export function openDoor(o: DoorOptions): () => void {
	let port: MessagePort | null = null;
	let chain: Promise<unknown> = Promise.resolve();

	const onMessage = (e: Event) => {
		const ev = e as MessageEvent;
		if (!o.appOrigin) return;
		if (
			!acceptHello({ origin: ev.origin, source: ev.source, data: ev.data }, o.appOrigin, o.opener)
		)
			return;
		port?.close();
		const ch = new MessageChannel();
		port = ch.port1;
		ch.port1.onmessage = (m: MessageEvent) => {
			const parsed = parseRequest(m.data);
			if (!parsed.ok) {
				const id = (m.data as { id?: unknown } | null)?.id;
				ch.port1.postMessage({
					id: typeof id === 'number' ? id : -1,
					ok: false,
					code: 'BAD_REQUEST',
					message: 'that request is not valid'
				});
				return;
			}
			chain = chain.then(async () => {
				const res = await o.service.handle(parsed.req);
				ch.port1.postMessage({ id: parsed.id, ...res });
			});
		};
		(ev.source as MessagePortTarget).postMessage(
			{ type: 'ready', version: PROTOCOL_VERSION },
			o.appOrigin,
			[ch.port2]
		);
	};
	o.target.addEventListener('message', onMessage);
	return () => {
		o.target.removeEventListener('message', onMessage);
		port?.close();
		port = null;
	};
}

interface MessagePortTarget {
	postMessage(message: unknown, targetOrigin: string, transfer: Transferable[]): void;
}
