// The vault's passkey, behind one small interface so every flow can be tested without an authenticator. The real one asks the
// browser for a platform or security-key credential on THIS origin with the PRF extension and user verification required; a
// credential without PRF cannot protect a vault and is refused in plain words, never stored as if it could.
export interface PrfAuthenticator {
	/** Creates a passkey for this origin. `prfEnabled` is false when the browser or the passkey cannot do PRF. */
	create(o: { rpId: string; rpName: string; userId: Uint8Array; userName: string }): Promise<{
		credentialId: Uint8Array;
		prfEnabled: boolean;
	}>;
	/** One user-verified assertion: the 32-byte PRF output for `salt`, or null when the passkey did not return one. */
	get(o: { rpId: string; credentialId: Uint8Array; salt: Uint8Array }): Promise<Uint8Array | null>;
}

export class PasskeyError extends Error {
	constructor(
		readonly code: 'NO_WEBAUTHN' | 'NO_PRF' | 'CANCELLED' | 'FAILED',
		message: string
	) {
		super(message);
		this.name = 'PasskeyError';
	}
}

export const PASSKEY_COPY = {
	noWebauthn:
		'This browser cannot create passkeys, so it cannot protect a vault. Use your signer instead.',
	noPrf:
		'This browser or passkey cannot protect a vault (it has no PRF support). Use your signer instead, or try another browser or passkey.',
	cancelled: 'The passkey prompt was cancelled. Nothing was changed.',
	failed: 'The passkey could not be used. Nothing was changed.'
} as const;

const b = (x: Uint8Array) => x as BufferSource;

/** The browser's authenticator. Not used in tests: they pass a double with a controllable PRF output. */
export function browserAuthenticator(): PrfAuthenticator {
	const creds = () => {
		if (
			typeof navigator === 'undefined' ||
			!navigator.credentials ||
			!('PublicKeyCredential' in globalThis)
		)
			throw new PasskeyError('NO_WEBAUTHN', PASSKEY_COPY.noWebauthn);
		return navigator.credentials;
	};
	const wrap = (e: unknown): never => {
		if (e instanceof PasskeyError) throw e;
		const name = (e as { name?: string } | null)?.name;
		if (name === 'NotAllowedError' || name === 'AbortError')
			throw new PasskeyError('CANCELLED', PASSKEY_COPY.cancelled);
		throw new PasskeyError('FAILED', PASSKEY_COPY.failed);
	};
	return {
		async create(o) {
			try {
				const cred = (await creds().create({
					publicKey: {
						rp: { id: o.rpId, name: o.rpName },
						user: { id: b(o.userId), name: o.userName, displayName: o.userName },
						challenge: b(crypto.getRandomValues(new Uint8Array(32))),
						pubKeyCredParams: [
							{ type: 'public-key', alg: -7 },
							{ type: 'public-key', alg: -257 }
						],
						authenticatorSelection: { userVerification: 'required', residentKey: 'required' },
						extensions: { prf: {} } as AuthenticationExtensionsClientInputs
					}
				})) as PublicKeyCredential | null;
				if (!cred) throw new PasskeyError('FAILED', PASSKEY_COPY.failed);
				const ext = cred.getClientExtensionResults() as { prf?: { enabled?: boolean } };
				return { credentialId: new Uint8Array(cred.rawId), prfEnabled: ext.prf?.enabled === true };
			} catch (e) {
				return wrap(e);
			}
		},
		async get(o) {
			try {
				const cred = (await creds().get({
					publicKey: {
						rpId: o.rpId,
						challenge: b(crypto.getRandomValues(new Uint8Array(32))),
						allowCredentials: [{ type: 'public-key', id: b(o.credentialId) }],
						userVerification: 'required',
						extensions: {
							prf: { eval: { first: b(o.salt) } }
						} as AuthenticationExtensionsClientInputs
					}
				})) as PublicKeyCredential | null;
				if (!cred) throw new PasskeyError('FAILED', PASSKEY_COPY.failed);
				const ext = cred.getClientExtensionResults() as {
					prf?: { results?: { first?: ArrayBuffer } };
				};
				const first = ext.prf?.results?.first;
				return first ? new Uint8Array(first) : null;
			} catch (e) {
				return wrap(e);
			}
		}
	};
}
