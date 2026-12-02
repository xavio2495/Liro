// The vault's half of enrolment (SPEC-VAULT §4): the vault's enrolment KEM key, the fingerprint a person compares, and the
// unwrap of the seed the signer sealed to that key. A port of the signer's `vault-wrap.ts` (`vaultAad`, `unwrapSeedForVault`):
// test/enrol.test.ts runs both against each other, so the two cannot drift apart.
import { v2 } from '@liro/envelope';
import { kmac256 } from '@noble/hashes/sha3-addons.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { mlkemDecapsulate, sealKeysFromSeed } from '@qorechain/qoreseal';

const te = new TextEncoder();
export const VAULT_LABEL = 'liro/vault/enrol/1';
const KEY_LABEL = 'liro/vault/enrol/key/1';
export const KEM_PUBLIC_BYTES = 1568;
export const KEM_SECRET_BYTES = 3168;
export const WRAPPED_SEED_BYTES = KEM_PUBLIC_BYTES + 12 + 32 + 16;

export class EnrolError extends Error {
	constructor(
		readonly code: 'BAD_LENGTH' | 'UNWRAP_FAILED',
		message: string
	) {
		super(message);
		this.name = 'EnrolError';
	}
}

export interface EnrolKeys {
	publicKey: Uint8Array;
	secretKey: Uint8Array;
}

/** The enrolment KEM key pair from its 32-byte seed. The seed is wiped. */
export function enrolKeys(seed: Uint8Array): EnrolKeys {
	const k = sealKeysFromSeed(seed);
	seed.fill(0);
	return { publicKey: k.mlkemPublicKey, secretKey: k.mlkemSecretKey };
}

export interface VaultBinding {
	nonce: Uint8Array;
	account: string;
	vaultOrigin: string;
	kemPublicKey: Uint8Array;
	/** the 32-byte id of the seal generation the seed belongs to */
	sealKeyHash: Uint8Array;
}

/** Writer{ str("liro/vault/enrol/1"), fixed(32) nonce, str(account), str(vaultOrigin), fixed(32) SHA-256(kemPublicKey), fixed(32) sealKeyHash } */
export function vaultAad(b: VaultBinding): Uint8Array {
	return new v2.W()
		.str(VAULT_LABEL)
		.fixed(b.nonce, 32, 'nonce')
		.str(b.account)
		.str(b.vaultOrigin)
		.fixed(sha256(b.kemPublicKey), 32, 'H(kemPublicKey)')
		.fixed(b.sealKeyHash, 32, 'sealKeyHash')
		.done();
}

const wrapKey = (ss: Uint8Array, ct: Uint8Array): Uint8Array =>
	kmac256(ss, new v2.W().str(KEY_LABEL).bytes(ct).done(), {
		dkLen: 32,
		personalization: te.encode(KEY_LABEL)
	});

/**
 * The 32-byte seal seed, or an `EnrolError` when anything it was bound to differs (another vault, account, key, generation or
 * nonce) or a byte was changed. The key material is wiped on every path.
 */
export async function unwrapSeed(
	kemSecretKey: Uint8Array,
	wrapped: Uint8Array,
	b: VaultBinding
): Promise<Uint8Array> {
	if (wrapped.length !== WRAPPED_SEED_BYTES)
		throw new EnrolError('BAD_LENGTH', `a wrapped seed is ${WRAPPED_SEED_BYTES} bytes`);
	const ct = wrapped.slice(0, KEM_PUBLIC_BYTES);
	const iv = wrapped.slice(KEM_PUBLIC_BYTES, KEM_PUBLIC_BYTES + 12);
	const body = wrapped.slice(KEM_PUBLIC_BYTES + 12); // ciphertext (32) then the tag (16): the form WebCrypto takes
	let ss: Uint8Array | null = null;
	let key: Uint8Array | null = null;
	try {
		ss = mlkemDecapsulate(kemSecretKey, ct);
		key = wrapKey(ss, ct);
		const k = await crypto.subtle.importKey('raw', key as BufferSource, 'AES-GCM', false, [
			'decrypt'
		]);
		const pt = await crypto.subtle.decrypt(
			{ name: 'AES-GCM', iv, additionalData: vaultAad(b) as BufferSource, tagLength: 128 },
			k,
			body
		);
		return new Uint8Array(pt);
	} catch {
		throw new EnrolError(
			'UNWRAP_FAILED',
			'the wrapped seed is not for this vault, account, key or generation'
		);
	} finally {
		key?.fill(0);
		ss?.fill(0);
	}
}

/**
 * Whether a seed is the generation it was announced as: `H("liro/v2/kem-key-id", ML-KEM public key)` of the pair it expands to,
 * the signer's own id for a generation. The wrap's AAD binds the CLAIMED id, not the seed's contents, so the vault checks that
 * itself before it keeps anything.
 */
export function seedMatchesGeneration(seed: Uint8Array, sealKeyHash: Uint8Array): boolean {
	const keys = sealKeysFromSeed(Uint8Array.from(seed));
	try {
		return v2.equalCt(v2.hashPure('KEM_KEY_ID', keys.mlkemPublicKey), sealKeyHash);
	} finally {
		keys.mlkemSecretKey.fill(0);
		keys.x25519SecretKey.fill(0);
	}
}

/** The first 16 hex characters of SHA-256(kemPublicKey ‖ devicePublicKey), as two groups of eight: what both windows show. */
export function fingerprint(kemPublicKey: Uint8Array, devicePublicKey: Uint8Array): string {
	const all = new Uint8Array(kemPublicKey.length + devicePublicKey.length);
	all.set(kemPublicKey);
	all.set(devicePublicKey, kemPublicKey.length);
	const hex = Array.from(sha256(all).slice(0, 8), (x) => x.toString(16).padStart(2, '0')).join('');
	return `${hex.slice(0, 8)} ${hex.slice(8)}`;
}
