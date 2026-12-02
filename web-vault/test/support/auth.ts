import { createHmac, randomBytes } from 'node:crypto';
import type { PrfAuthenticator } from '../../src/lib/webauthn.ts';
import { PasskeyError } from '../../src/lib/webauthn.ts';

/**
 * A passkey double with a controllable PRF: each credential has its own secret, and the PRF output is HMAC(secret, salt), as a
 * real authenticator's is. `taps` counts the user-verified assertions, so a test can say how many times a person was asked.
 */
export function fakeAuth(o: { prfEnabled?: boolean; cancel?: () => boolean } = {}) {
	const secrets = new Map<string, Buffer>();
	const state = { taps: 0, creates: 0 };
	const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
	const auth: PrfAuthenticator = {
		async create() {
			state.creates += 1;
			const id = new Uint8Array(randomBytes(16));
			secrets.set(hex(id), randomBytes(32));
			return { credentialId: id, prfEnabled: o.prfEnabled ?? true };
		},
		async get({ credentialId, salt }) {
			if (o.cancel?.()) throw new PasskeyError('CANCELLED', 'cancelled');
			const secret = secrets.get(hex(credentialId));
			if (!secret) return null;
			state.taps += 1;
			return new Uint8Array(createHmac('sha256', secret).update(salt).digest());
		}
	};
	return { auth, state, secrets };
}
