// Small helpers for the secrets a sender holds: the gateway stores only a SHA-256 of each token.
const hex = (b: ArrayBuffer | Uint8Array) =>
	Array.from(new Uint8Array(b instanceof Uint8Array ? b : b), (x) =>
		x.toString(16).padStart(2, '0')
	).join('');

/** SHA-256 hex of a token, as the sender registers it. */
export async function verifierHash(token: Uint8Array): Promise<string> {
	return hex(await crypto.subtle.digest('SHA-256', token as BufferSource));
}

export const toB64url = (b: Uint8Array): string =>
	btoa(String.fromCharCode(...b))
		.replace(/\+/g, '-')
		.replace(/\//g, '_')
		.replace(/=+$/, '');

export const fromB64url = (s: string): Uint8Array => {
	const pad = '='.repeat((4 - (s.length % 4)) % 4);
	return Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad), (c) =>
		c.charCodeAt(0)
	);
};
