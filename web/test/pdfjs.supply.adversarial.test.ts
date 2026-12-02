import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// Supply-chain probes of the vendored PDF reader (dev-tester). They are tripwires for the next upgrade as much as checks of
// this one: a new pdf.js that evaluates text, reaches a new host, or a deployment that serves its workers without a policy.
const STATIC = join(__dirname, '..', 'static');
const code = (n: string) => readFileSync(join(STATIC, 'pdfjs', n), 'utf8');
const FILES = ['pdf.min.mjs', 'pdf.worker.min.mjs'];

describe('the vendored PDF reader does not reach for what the page policy forbids', () => {
	it('neither code file evaluates text or loads other scripts', () => {
		for (const f of FILES) {
			const src = code(f);
			expect(src, f).not.toMatch(/(^|[^\w$.])eval\s*\(/);
			expect(src, f).not.toMatch(/new\s+Function\s*\(/);
			expect(src, f).not.toMatch(/(^|[^\w$.])Function\s*\(/);
			expect(src, f).not.toMatch(/importScripts/);
			expect(src, f).not.toMatch(/sendBeacon|WebSocket|EventSource/);
		}
	});

	it('the only addresses written into the code are namespaces, a licence and test values', () => {
		const allowed =
			/^https?:\/\/(www\.w3\.org|www\.apache\.org|www\.xfa\.org|ns\.adobe\.com|example\.com|foo\.bar)(\/|$)/;
		for (const f of FILES) {
			const urls = code(f).match(/https?:\/\/[A-Za-z0-9._~:/?#@!$&()*+,;=%-]{4,120}/g) ?? [];
			for (const u of urls) expect(u, `${f}: ${u}`).toMatch(allowed);
		}
	});

	it('a CMap or font is only ever fetched by a name from a fixed list', () => {
		// the name comes from the PDF: the reader must refuse anything not in its own table before it builds an address
		expect(code('pdf.worker.min.mjs')).toMatch(/Unknown CMap name/);
	});
});

describe('the policy of the workers', () => {
	// PDF-1: a <meta> policy does not reach a worker. A worker takes the policy of the response that served its script, and
	// the hosts' header file only sets frame-ancestors for everything. So the page's "no eval, no other hosts" does not hold
	// inside the two workers that run the reader.
	const headers = readFileSync(join(STATIC, '_headers'), 'utf8');
	const block = (path: string) => {
		const m = headers.match(
			new RegExp(`^${path.replace(/[*/]/g, '\\$&')}\\s*\\n((?:[ \\t]+.*\\n?)+)`, 'm')
		);
		return m?.[1] ?? '';
	};

	it.fails('the worker scripts are served with a policy of their own', () => {
		const ours = block('/_app/immutable/workers/*');
		const reader = block('/pdfjs/*');
		for (const b of [ours, reader]) {
			expect(b).toMatch(/Content-Security-Policy:.*script-src 'self'/);
			expect(b).not.toMatch(/unsafe-eval/);
			expect(b).toMatch(/connect-src ('self'|'none')/);
		}
	});
});
