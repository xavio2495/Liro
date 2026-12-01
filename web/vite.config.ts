import { execSync } from 'node:child_process';
import { mdsvex } from 'mdsvex';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

// The page may read the chain only through the two gateways it is built for; a build for another network
// names its own gateways with the same variables the page reads (see src/lib/room/config.ts).
const origin = (url: string | undefined, fallback: string): `${string}://${string}` => {
	try {
		return new URL(url ?? fallback).origin as `${string}://${string}`;
	} catch {
		return new URL(fallback).origin as `${string}://${string}`;
	}
};
const gateways: `${string}://${string}`[] = [
	origin(process.env.VITE_EVM_RPC, 'https://evm-testnet.qore.host'),
	origin(process.env.VITE_REST, 'https://api-testnet.qore.host')
];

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
	plugins: [
		sveltekit({
			compilerOptions: {
				// Force runes mode for the project, except for libraries. Can be removed in svelte 6.
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			adapter: adapter(),
			version: { name: buildVersion },
			// Hashes for the few inline scripts the framework writes, in a <meta> tag on every prerendered page. Nothing
			// else may run, load or connect. frame-ancestors cannot be set in a <meta>; it is in static/_headers.
			csp: {
				mode: 'hash',
				directives: {
					'default-src': ['none'],
					'script-src': ['self'],
					'style-src': ['self'],
					'img-src': ['self', 'data:'],
					'font-src': ['self'],
					'connect-src': ['self', ...(gateways as never[])],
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
