import { profileFromEnv } from '@liro/envelope';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig, type Plugin } from 'vite';

// A static single-page app with its own origin. The app it serves is named at build time (VITE_LIRO_APP_ORIGIN); the chain it
// reads is the network profile's (the same variables the page reads). No server code, no third-party script, no inline script.
const profile = profileFromEnv({
	LIRO_NETWORK: process.env.VITE_LIRO_NETWORK,
	LIRO_I_UNDERSTAND_MAINNET: process.env.VITE_LIRO_I_UNDERSTAND_MAINNET
});
const origin = (url: string | undefined): string | undefined => {
	try {
		return url ? new URL(url).origin : undefined;
	} catch {
		return undefined;
	}
};
/** The only origins the vault may connect to: the chain's RPC and REST gateways, nothing else. */
const connect = [
	...new Set(
		[
			origin(process.env.VITE_EVM_RPC ?? profile.endpoints.evmRpc),
			origin(process.env.VITE_REST ?? profile.endpoints.rest)
		].filter((o): o is string => o !== undefined)
	)
];

/** The headers file the host serves with the vault. `frame-ancestors` cannot be set in a <meta>, so it has to be a header. */
export const vaultHeaders = (): string =>
	[
		'/*',
		`  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self' ${connect.join(' ')}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'`,
		// no Cross-Origin-Opener-Policy: the app opens the vault in a window and the vault answers its opener, which a
		// same-origin COOP would sever. The vault is protected by its own origin, its door checks and frame-ancestors instead.
		'  Cross-Origin-Resource-Policy: same-origin',
		'  Referrer-Policy: no-referrer',
		'  X-Content-Type-Options: nosniff',
		'  Permissions-Policy: publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=()',
		'  Cache-Control: no-cache',
		''
	].join('\n');

const headers = (): Plugin => ({
	name: 'liro-vault-headers',
	generateBundle() {
		this.emitFile({ type: 'asset', fileName: '_headers', source: vaultHeaders() });
	}
});

export default defineConfig({
	plugins: [svelte({ compilerOptions: { runes: true } }), headers()],
	build: { target: 'es2022', sourcemap: false, assetsInlineLimit: 0, cssCodeSplit: false },
	base: './'
});
