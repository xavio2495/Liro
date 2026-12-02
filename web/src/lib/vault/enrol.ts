// Setting up the vault from the page (SPEC-VAULT §4): the vault makes its keys in its own window, the paired signer wraps the
// seal seed to them after the person says yes at its terminal (comparing the same short code the vault shows), and the vault
// keeps the wrapped seed behind the passkey. The page only carries the messages: it never sees a key in the clear.
import type { BridgeClient } from '../bridge/client.ts';
import { CONFIRM_MS } from '../bridge/client.ts';
import { b64u, unb64u } from '../bridge/crypto.ts';
import { type VaultClient, VaultClientError } from './client.ts';

const wrong = (what: string) =>
	new VaultClientError(
		'BAD_ANSWER',
		`The signer’s answer was not as expected: ${what}. Nothing was set up.`
	);

const field = (v: unknown, n: number, what: string): Uint8Array => {
	if (typeof v !== 'string') throw wrong(what);
	try {
		return unb64u(v, n);
	} catch {
		throw wrong(what);
	}
};
const anyBytes = (v: unknown, max: number, what: string): Uint8Array => {
	if (typeof v !== 'string') throw wrong(what);
	let out: Uint8Array;
	try {
		out = unb64u(v);
	} catch {
		throw wrong(what);
	}
	if (out.length === 0 || out.length > max) throw wrong(what);
	return out;
};
const hex32 = (v: unknown, what: string): Uint8Array => {
	if (typeof v !== 'string' || !/^[0-9a-f]{64}$/.test(v)) throw wrong(what);
	return Uint8Array.from(v.match(/../g) as string[], (h) => parseInt(h, 16));
};
const decimal = (v: unknown, what: string): bigint => {
	if (typeof v !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(v)) throw wrong(what);
	return BigInt(v);
};

export interface Enrolled {
	account: string;
	expiresAt: bigint;
	fingerprint: string;
}

export async function enrolVault(
	vault: VaultClient,
	bridge: Pick<BridgeClient, 'call'>,
	o: {
		/** the code both windows must show, as soon as the vault has made its keys */
		onCode?: (fingerprint: string) => void;
		/** the account's other current device cards, so the signed list names every device */
		otherCards?: Uint8Array[];
	} = {}
): Promise<Enrolled> {
	const req = await vault.request<{
		vaultOrigin?: unknown;
		kemPublicKey?: unknown;
		devicePublicKey?: unknown;
		nonce?: unknown;
		fingerprint?: unknown;
	}>({ type: 'enrol-begin' });
	const kem = req?.kemPublicKey;
	const device = req?.devicePublicKey;
	const nonce = req?.nonce;
	if (
		req?.vaultOrigin !== vault.origin ||
		!(kem instanceof Uint8Array) ||
		kem.length !== 1568 ||
		!(device instanceof Uint8Array) ||
		device.length !== 2592 ||
		!(nonce instanceof Uint8Array) ||
		nonce.length !== 32 ||
		typeof req.fingerprint !== 'string'
	)
		throw new VaultClientError(
			'BAD_ANSWER',
			'The vault’s setup request was not as expected. Nothing was set up.'
		);
	o.onCode?.(req.fingerprint);
	const r = await bridge.call<Record<string, unknown>>(
		'/v2/vault/enrol',
		{
			vaultOrigin: vault.origin,
			kemPublicKey: b64u(kem),
			devicePublicKey: b64u(device),
			nonce: b64u(nonce),
			...(o.otherCards?.length ? { otherCards: o.otherCards.map(b64u) } : {})
		},
		{ timeoutMs: CONFIRM_MS }
	);
	const done = await vault.request<{
		account?: unknown;
		expiresAt?: unknown;
		fingerprint?: unknown;
	}>({
		type: 'enrol-finish',
		wrappedSeed: field(r.wrappedSeed, 1628, 'wrapped seed'),
		deviceCard: anyBytes(r.deviceCard, 16_384, 'device card'),
		cardHash: hex32(r.cardHash, 'card hash'),
		deviceList: anyBytes(r.deviceList, 65_536, 'device list'),
		listSeq: decimal(r.listSeq, 'list number'),
		sealKeyHash: hex32(r.sealKeyHash, 'key generation'),
		expiresAt: decimal(r.expiresAt, 'expiry')
	});
	if (typeof done?.account !== 'string' || typeof done.expiresAt !== 'bigint')
		throw new VaultClientError('BAD_ANSWER', 'The vault did not confirm the setup.');
	return { account: done.account, expiresAt: done.expiresAt, fingerprint: req.fingerprint };
}
