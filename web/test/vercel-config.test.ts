import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { source, vercelConfig } from '../scripts/vercel-config.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const headers = readFileSync(join(here, '..', 'static', '_headers'), 'utf8');
const RPC = 'https://rpc-testnet.qore.host';

type Rule = { source: string; headers: { key: string; value: string }[] };
const config = vercelConfig(headers) as {
	cleanUrls: boolean;
	rewrites: unknown[];
	headers: Rule[];
};
/** What a host where the LAST matching rule wins would send for a path. */
const lastWins = (path: string) => {
	let csp = '';
	for (const r of config.headers) {
		const re = new RegExp(
			`^${r.source
				.replace(/\(\.\*\)/g, '§')
				.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
				.replace(/§/g, '.*')}$`
		);
		const h = r.headers.find((x) => x.key === 'Content-Security-Policy');
		if (re.test(path) && h) csp = h.value;
	}
	return csp;
};
const connect = (csp: string) => /connect-src ([^;]*)/.exec(csp)?.[1] ?? '';

describe('the host configuration generated from _headers', () => {
	it('keeps the fallback for document links, clean urls and transport security', () => {
		expect(config.cleanUrls).toBe(true);
		expect(config.rewrites).toEqual([{ source: '/d/:path*', destination: '/app' }]);
		const all = config.headers.find((r) => r.source === '/(.*)');
		expect(all?.headers.map((h) => h.key)).toContain('Strict-Transport-Security');
		expect(all?.headers.map((h) => h.key)).toContain('X-Content-Type-Options');
	});

	it('the checking workers reach the chain, the ones that hold something do not', () => {
		for (const w of ['light.worker-a.js', 'verify.worker-a.js'])
			expect(connect(lastWins(`/_app/immutable/workers/${w}`)), w).toContain(RPC);
		for (const w of ['argon.worker-a.js', 'pdfThumb.worker-a.js'])
			expect(connect(lastWins(`/_app/immutable/workers/${w}`)), w).toBe("'self'");
		expect(connect(lastWins('/pdfjs/pdf.worker.min.mjs'))).toBe("'none'");
	});

	it('every worker in the source is one of those two kinds, so a new one is a decision and not a default', () => {
		const found: string[] = [];
		const walk = (d: string) => {
			for (const e of readdirSync(d, { withFileTypes: true })) {
				if (e.isDirectory()) walk(join(d, e.name));
				else if (/\.worker\.ts$/.test(e.name)) found.push(e.name.replace(/\.ts$/, ''));
			}
		};
		walk(join(here, '..', 'src'));
		expect(found.sort()).toEqual([
			'argon.worker',
			'light.worker',
			'pdfThumb.worker',
			'verify.worker'
		]);
	});

	it('refuses a rule it cannot translate faithfully', () => {
		expect(() => source('/a/*/b')).toThrow();
		expect(() => vercelConfig('/only/*\n  X: y\n')).toThrow();
	});
});
