// The page's side of connecting to the local signer: start pairing, wait while the person answers "show a code?" at the
// signer's terminal, ask for the eight words, finish while the person answers "accept?" there, and hold the paired client.
// Nothing here is trusted beyond the bridge's own proof (client.ts); a wrong code, a refusal and a signer that is not running
// each end in a plain sentence.
import { BridgeClient, BridgeError, NotYourBridge } from '../bridge/client.ts';
import { BadCode } from '../bridge/transcript.ts';

export type SignerPhase = 'idle' | 'starting' | 'needCode' | 'finishing' | 'paired' | 'failed';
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
		this.set({ phase: 'idle', address: null, network: null, error: null });
		await c?.close().catch(() => {});
	}
}
