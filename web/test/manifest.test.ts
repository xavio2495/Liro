import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

describe('the web app manifest', () => {
	const m = JSON.parse(
		readFileSync(new URL('../static/manifest.webmanifest', import.meta.url), 'utf8')
	);
	it('opens .liro files in the Verify page and stays inside the site', () => {
		expect(m.file_handlers).toEqual([
			{
				action: '/verify',
				accept: { 'application/x-liro': ['.liro'] },
				launch_type: 'single-client'
			}
		]);
		expect(m.start_url).toBe('/');
		expect(m.scope).toBe('/');
		expect(m.display).toBe('standalone');
	});
	it('is linked from the page shell, and the CSP allows a same-origin manifest', () => {
		const shell = readFileSync(new URL('../src/app.html', import.meta.url), 'utf8');
		expect(shell).toMatch(/rel="manifest" href="%sveltekit\.assets%\/manifest\.webmanifest"/);
		const cfg = readFileSync(new URL('../vite.config.ts', import.meta.url), 'utf8');
		expect(cfg).toMatch(/'manifest-src': \['self'\]/);
	});
});

describe('the content security policy and the local bridge', () => {
	it('lets the page reach 127.0.0.1 on any port, and no other local or private address', () => {
		const cfg = readFileSync(new URL('../vite.config.ts', import.meta.url), 'utf8');
		expect(cfg).toMatch(
			/'connect-src': \['self', \.\.\.\(gateways as never\[\]\), 'http:\/\/127\.0\.0\.1:\*'\]/
		);
		expect(cfg).not.toMatch(/localhost|192\.168|10\.0\.|\[::1\]/);
	});
});
