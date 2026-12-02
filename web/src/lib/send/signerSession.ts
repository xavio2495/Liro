// The page's side of connecting to the local signer: start pairing, wait while the person answers "show a code?" at the
// signer's terminal, ask for the eight words, finish while the person answers "accept?" there, and hold the paired client.
// Nothing here is trusted beyond the bridge's own proof (client.ts); a wrong code, a refusal and a signer that is not running
// each end in a plain sentence.
import { BridgeClient, BridgeError, NotYourBridge } from '../bridge/client.ts';
import { BadCode, confirmationMatches } from '../bridge/transcript.ts';

export type SignerPhase =
	| 'idle'
	| 'starting'
	| 'needCode'
	| 'finishing'
	/** A link pairing: waiting for the person to accept at the terminal AND to type the four digits it shows. */
	| 'confirming'
	| 'paired'
	| 'failed';
export interface SignerState {
	phase: SignerPhase;
	address: string | null;
	network: string | null;
	error: string | null;
}

export const DEFAULT_SIGNER_PORT = 41763;

const sentence = (e: unknown): string => {
	if (e instanceof NotYourBridge) return `${e.message}. Do not continue.`;
	if (e instanceof BridgeError) return e.message || 'The signer refused.';
	if (e instanceof Error && e.message) return e.message;
	return 'Something went wrong while connecting to the signer.';
};

export class SignerSession {
	state: SignerState = { phase: 'idle', address: null, network: null, error: null };
	private client: BridgeClient | null = null;
	private pairing: { finish(words: string): Promise<unknown> } | null = null;
	/** A one-click link's secret and port, held in memory only (never in storage or the address bar). */
	private pendingLink: { secret: Uint8Array; port?: number } | null = null;
	/** What a link pairing is waiting for: the signer's answer (with the digits this side computed) and the digits the person typed. */
	private linkWait: {
		fin?: {
			confirmation: string;
			activate(): { address: string; network: string };
			discard(): void;
		};
		typed?: string;
		client: BridgeClient;
	} | null = null;
	private listeners = new Set<(s: SignerState) => void>();

	constructor(private readonly o: { origin: string; fetch?: typeof fetch; port?: number }) {}

	subscribe(f: (s: SignerState) => void): () => void {
		this.listeners.add(f);
		return () => this.listeners.delete(f);
	}
	private set(patch: Partial<SignerState>) {
		this.state = { ...this.state, ...patch };
		for (const f of this.listeners) f(this.state);
	}

	/** Keeps the secret of a pairing link the page was opened with. The caller has already removed it from the address. */
	setPendingLink(secret: Uint8Array, port?: number) {
		this.pendingLink?.secret.fill(0);
		this.pendingLink = { secret, ...(port !== undefined ? { port } : {}) };
		this.set({ error: null });
	}
	get hasPendingLink(): boolean {
		return this.pendingLink !== null;
	}

	/**
	 * Pairs with the link's secret. The signer's terminal asks the person to accept and shows four digits; the page makes no
	 * request with this session until the person has TYPED those four digits and they match (LINK-1). The page does not show
	 * its own copy of the digits.
	 */
	async connectWithLink(): Promise<void> {
		const link = this.pendingLink;
		if (!link || this.state.phase === 'starting' || this.state.phase === 'confirming') return;
		this.pendingLink = null;
		await this.client?.close().catch(() => {});
		this.set({ phase: 'starting', error: null, address: null, network: null });
		const client = new BridgeClient({
			base: `http://127.0.0.1:${link.port ?? this.o.port ?? DEFAULT_SIGNER_PORT}`,
			origin: this.o.origin,
			...(this.o.fetch ? { fetch: this.o.fetch } : {})
		});
		try {
			const pairing = await client.pairStartLink(link.secret);
			this.client = client;
			this.linkWait = { client };
			this.set({ phase: 'confirming' });
			const wait = this.linkWait;
			try {
				wait.fin = await pairing.finish();
			} finally {
				link.secret.fill(0);
			}
			this.tryCompleteLink();
		} catch (e) {
			link.secret.fill(0);
			this.linkWait?.fin?.discard();
			this.linkWait = null;
			this.client = null;
			this.set({ phase: 'failed', error: sentence(e) });
		}
	}

	/** The four digits the person read from the signer's terminal. */
	submitDigits(typed: string) {
		if (this.state.phase !== 'confirming' || !this.linkWait) return;
		this.linkWait.typed = typed;
		this.tryCompleteLink();
	}

	private tryCompleteLink() {
		const w = this.linkWait;
		if (!w || !w.fin || w.typed === undefined) return;
		this.linkWait = null;
		if (confirmationMatches(w.typed, w.fin.confirmation)) {
			const info = w.fin.activate();
			this.set({ phase: 'paired', address: info.address, network: info.network, error: null });
			return;
		}
		// the digits differ: this is not the signer the person is looking at. Nothing was sent with the session.
		w.fin.discard();
		this.client = null;
		this.set({
			phase: 'failed',
			error:
				'Those are not the digits your terminal shows, so this pairing was not used. If your terminal showed nothing, or other digits, something else may be listening on this computer. Do not go on.'
		});
	}

	/** The paired client, or null: nothing else may use the signer. */
	get bridge(): BridgeClient | null {
		return this.state.phase === 'paired' ? this.client : null;
	}

	/** Asks the signer to pair. The person answers at its terminal; then `needCode`. */
	async connect(port: number = this.o.port ?? DEFAULT_SIGNER_PORT): Promise<void> {
		if (this.state.phase === 'starting' || this.state.phase === 'finishing') return;
		if (!Number.isInteger(port) || port < 1 || port > 65_535) {
			this.set({ phase: 'failed', error: 'The signer port is a number from 1 to 65535.' });
			return;
		}
		await this.client?.close().catch(() => {});
		this.set({ phase: 'starting', error: null, address: null, network: null });
		const client = new BridgeClient({
			base: `http://127.0.0.1:${port}`,
			origin: this.o.origin,
			...(this.o.fetch ? { fetch: this.o.fetch } : {})
		});
		try {
			this.pairing = await client.pairStart();
			this.client = client;
			this.set({ phase: 'needCode' });
		} catch (e) {
			this.pairing = null;
			this.client = null;
			this.set({ phase: 'failed', error: sentence(e) });
		}
	}

	/** The eight words the signer showed. */
	async submitCode(words: string): Promise<void> {
		if (this.state.phase !== 'needCode' || !this.pairing) return;
		this.set({ phase: 'finishing', error: null });
		try {
			const info = (await this.pairing.finish(words)) as { address: string; network: string };
			this.pairing = null;
			this.set({ phase: 'paired', address: info.address, network: info.network });
		} catch (e) {
			// a mistyped code can be tried again: words that are not eight words of the list (nothing was sent), or the signer
			// saying the code was wrong (it allows a few tries); anything else ends the pairing
			const typo =
				e instanceof BadCode ||
				(e instanceof BridgeError && e.code === 'PAIRING_FAILED' && /wrong code/.test(e.message));
			this.set({
				phase: typo ? 'needCode' : 'failed',
				error:
					e instanceof BadCode
						? 'Type the eight words exactly as the signer shows them.'
						: sentence(e)
			});
			if (!typo) this.pairing = null;
		}
	}

	async disconnect(): Promise<void> {
		const c = this.client;
		this.client = null;
		this.pairing = null;
		this.pendingLink?.secret.fill(0);
		this.pendingLink = null;
		this.linkWait?.fin?.discard();
		this.linkWait = null;
		this.set({ phase: 'idle', address: null, network: null, error: null });
		await c?.close().catch(() => {});
	}
}
