// Writes the `vercel.json` for a static build from the build's own `_headers`, so a host that does not read `_headers` serves
// the same policies. Hand-copied rules drift: the workers' policy on a host did, and the block-header check could not reach the
// chain. Usage: node scripts/vercel-config.mjs <build directory>
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/** @typedef {{ key: string, value: string }} Header */
/** @typedef {{ source: string, headers: Header[] }} Rule */

/**
 * `_headers` blocks, in file order: a path line starting with `/`, then indented `Name: value` lines.
 * @param {string} text
 * @returns {{ path: string, headers: Header[] }[]}
 */
export function parseHeaders(text) {
	/** @type {{ path: string, headers: Header[] }[]} */
	const blocks = [];
	/** @type {{ path: string, headers: Header[] } | null} */
	let current = null;
	for (const line of text.split('\n')) {
		if (!line.trim() || line.startsWith('#')) continue;
		if (line.startsWith('/')) {
			current = { path: line.trim(), headers: [] };
			blocks.push(current);
			continue;
		}
		const m = /^\s+([A-Za-z0-9-]+):\s*(.*)$/.exec(line);
		if (!m || !current) throw new Error(`_headers: cannot read the line: ${line}`);
		current.headers.push({ key: String(m[1]), value: String(m[2]).trim() });
	}
	return blocks;
}

/**
 * A `_headers` path as a Vercel source pattern: `*` (only at the end) becomes `(.*)`.
 * @param {string} path
 */
export function source(path) {
	const star = path.indexOf('*');
	if (star !== -1 && star !== path.length - 1)
		throw new Error(`_headers: a * only at the end: ${path}`);
	return star === -1 ? path : `${path.slice(0, -1)}(.*)`;
}

/** @param {string} headersText */
export function vercelConfig(headersText) {
	/** @type {Rule[]} */
	const rules = parseHeaders(headersText).map((b) => ({
		source: source(b.path),
		headers: b.headers
	}));
	const all = rules.find((r) => r.source === '/(.*)');
	if (!all) throw new Error('_headers has no rule for every path');
	// transport security is the host's to send: `_headers` hosts add it themselves, Vercel needs it named
	if (!all.headers.some((h) => h.key.toLowerCase() === 'strict-transport-security'))
		all.headers.push({
			key: 'Strict-Transport-Security',
			value: 'max-age=63072000; includeSubDomains'
		});
	return {
		cleanUrls: true,
		// /d/<docId> cannot be prerendered: the single-page fallback serves it
		rewrites: [{ source: '/d/:path*', destination: '/app' }],
		// in file order: where two rules set one header for a path, the later (more specific) one is meant to win
		headers: rules
	};
}

if (import.meta.url === `file://${process.argv[1]}`) {
	const dir = process.argv[2];
	if (!dir) {
		console.error('usage: node scripts/vercel-config.mjs <build directory>');
		process.exit(2);
	}
	const out = vercelConfig(readFileSync(join(dir, '_headers'), 'utf8'));
	writeFileSync(join(dir, 'vercel.json'), JSON.stringify(out, null, 2) + '\n');
	console.log(`wrote ${join(dir, 'vercel.json')} with ${out.headers.length} header rules`);
}
