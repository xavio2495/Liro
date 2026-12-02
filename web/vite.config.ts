import { execSync } from 'node:child_process';
import { profileFromEnv } from '@liro/envelope';
import { mdsvex } from 'mdsvex';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

// The page may read the chain only through the gateways of the network it is built for (the network profile), or the
// ones a build names with the same variables the page reads (see src/lib/room/config.ts).
const profile = profileFromEnv({
	LIRO_NETWORK: process.env.VITE_LIRO_NETWORK,
	LIRO_I_UNDERSTAND_MAINNET: process.env.VITE_LIRO_I_UNDERSTAND_MAINNET
});
const origin = (url: string | undefined): `${string}://${string}` | undefined => {
	try {
		return url ? (new URL(url).origin as `${string}://${string}`) : undefined;
	} catch {
		return undefined;
	}
};
const gateways = [
	origin(process.env.VITE_EVM_RPC ?? profile.endpoints.evmRpc),
	origin(process.env.VITE_REST ?? profile.endpoints.rest),
	// block headers and state proofs (the header check)
	origin(profile.endpoints.rpc),
	// the email relay, when the build names one
	origin(process.env.VITE_LIRO_RELAY ?? profile.services.relay),
	// the storage service, when the build names one
	origin(process.env.VITE_LIRO_GATEWAY),
	// and, when that service keeps files in a bucket, where the upload and download links it signs point
	...(process.env.VITE_LIRO_STORAGE ?? '').split(/[\s,]+/).map(origin)
].filter((o): o is `${string}://${string}` => o !== undefined);

// The framework stamps every build with the time, which makes two builds of one commit differ in every page. The
// commit is the stamp instead, so a build can be compared with a published hash.
const buildVersion = (() => {
	if (process.env.LIRO_BUILD_VERSION) return process.env.LIRO_BUILD_VERSION;
	try {
		return execSync('git rev-parse HEAD', { stdio: ['ignore', 'pipe', 'ignore'] })
			.toString()
			.trim();
	} catch {
		return 'unversioned';
	}
})();

// Static site only: every route is prerendered, there are no server routes and no secrets. The page is a
// verifier and an explorer; everything it knows comes from the public chain, checked in the browser.
export default defineConfig({
	build: {
		rolldownOptions: {
			output: {
				// The two large libraries get chunks of their own, so no single file carries them both with our code. Only
				// the modules pages already load are moved: the size budget checks that no page's first load grows.
				codeSplitting: {
					groups: [
						{ name: 'chain-lib', test: /node_modules[\\/](viem|ox|abitype)[\\/]/ },
						{ name: 'curves', test: /node_modules[\\/](@noble[\\/]curves|@scure[\\/]base)[\\/]/ }
					]
				}
			}
		}
	},
	plugins: [
		sveltekit({
			compilerOptions: {
				// Force runes mode for the project, except for libraries. Can be removed in svelte 6.
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			// /d/<docId> cannot be prerendered (any id is valid), so it is served by a single-page fallback; the host rewrites /d/* to it
			adapter: adapter({ fallback: 'app.html' }),
			version: { name: buildVersion },
			// Hashes for the few inline scripts the framework writes, in a <meta> tag on every prerendered page. Nothing
			// else may run, load or connect. frame-ancestors cannot be set in a <meta>; it is in static/_headers.
			csp: {
				mode: 'hash',
				directives: {
					'default-src': ['none'],
					'script-src': ['self'],
					'style-src': ['self'],
					'img-src': ['self', 'data:', 'blob:'],
					'font-src': ['self'],
					// the local signer's bridge is reached at 127.0.0.1 on a port chosen at pairing: nothing else on the machine is named
					'connect-src': ['self', ...(gateways as never[]), 'http://127.0.0.1:*'],
					'worker-src': ['self'],
					'manifest-src': ['self'],
					'object-src': ['none'],
					'base-uri': ['none'],
					'form-action': ['none']
				}
			},
			preprocess: [mdsvex({ extensions: ['.svx'] })],
			extensions: ['.svelte', '.svx']
		})
	]
});
