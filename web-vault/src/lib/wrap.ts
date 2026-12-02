// The vault's storage wrap (SPEC-VAULT §3). A WebAuthn passkey's PRF output is the only secret; from it come two things by HKDF
// with separate labels: a non-extractable AES-256-GCM key that wraps the stored blob, and the seed of the vault's enrolment
// KEM key (which only the enrol step uses). Nothing is stored except the wrapped blob, the vault salt and the credential id.
const te = new TextEncoder();
export const BLOB_LABEL = 'liro/vault/blob/1';
export const WRAP_INFO = 'liro/vault/wrap/1';
export const ENROL_KEM_INFO = 'liro/vault/enrol-kem/1';
export const SALT_BYTES = 32;
export const PRF_BYTES = 32;

const need = (b: Uint8Array, n: number, what: string) => {
	if (!(b instanceof Uint8Array) || b.length !== n)
		throw new RangeError(`${what} must be ${n} bytes`);
};
const buf = (b: Uint8Array) => b as BufferSource;

async function hkdfBase(prf: Uint8Array): Promise<CryptoKey> {
	need(prf, PRF_BYTES, 'the PRF output');
	return crypto.subtle.importKey('raw', buf(prf), 'HKDF', false, ['deriveKey', 'deriveBits']);
}

/** The AES-256-GCM key that wraps the blob: derived, non-extractable, usable only for encrypt and decrypt. */
export async function blobKey(prf: Uint8Array, vaultSalt: Uint8Array): Promise<CryptoKey> {
	need(vaultSalt, SALT_BYTES, 'the vault salt');
	return crypto.subtle.deriveKey(
		{ name: 'HKDF', hash: 'SHA-256', salt: buf(vaultSalt), info: buf(te.encode(WRAP_INFO)) },
		await hkdfBase(prf),
		{ name: 'AES-GCM', length: 256 },
		false,
		['encrypt', 'decrypt']
	);
}

/** The 32-byte seed of the enrolment KEM key. The caller wipes it as soon as the key pair is made. */
export async function enrolKemSeed(prf: Uint8Array, vaultSalt: Uint8Array): Promise<Uint8Array> {
	need(vaultSalt, SALT_BYTES, 'the vault salt');
	return new Uint8Array(
		await crypto.subtle.deriveBits(
			{ name: 'HKDF', hash: 'SHA-256', salt: buf(vaultSalt), info: buf(te.encode(ENROL_KEM_INFO)) },
			await hkdfBase(prf),
			256
		)
	);
}

/** AAD = "liro/vault/blob/1" ‖ credentialId: a blob cannot be moved to another credential's slot. */
const blobAad = (credentialId: Uint8Array) => {
	const label = te.encode(BLOB_LABEL);
	const out = new Uint8Array(label.length + credentialId.length);
	out.set(label);
	out.set(credentialId, label.length);
	return out;
};

export interface WrappedBlob {
	iv: Uint8Array;
	ciphertext: Uint8Array;
}

export async function wrapBlob(
	key: CryptoKey,
	credentialId: Uint8Array,
	plain: Uint8Array
): Promise<WrappedBlob> {
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const ct = await crypto.subtle.encrypt(
		{ name: 'AES-GCM', iv: buf(iv), additionalData: buf(blobAad(credentialId)), tagLength: 128 },
		key,
		buf(plain)
	);
	return { iv, ciphertext: new Uint8Array(ct) };
}

/** The plaintext, or null when the key, the credential or the bytes are not the ones it was wrapped with. */
export async function unwrapBlob(
	key: CryptoKey,
	credentialId: Uint8Array,
	w: WrappedBlob
): Promise<Uint8Array | null> {
	try {
		const pt = await crypto.subtle.decrypt(
			{
				name: 'AES-GCM',
				iv: buf(w.iv),
				additionalData: buf(blobAad(credentialId)),
				tagLength: 128
			},
			key,
			buf(w.ciphertext)
		);
		return new Uint8Array(pt);
	} catch {
		return null;
	}
}
