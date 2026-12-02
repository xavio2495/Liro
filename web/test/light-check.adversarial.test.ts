// dev-tester's probes of the header check in the page (bd06b52). `it.fails` marks a known gap: flip it to `it` when it is fixed.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ChainTrustError } from '@liro/lightproof';
import { describe, expect, it } from 'vitest';
import { lightContext } from '../src/lib/light/reader.ts';

const here = dirname(fileURLToPath(import.meta.url));
const headers = readFileSync(join(here, '..', 'static', '_headers'), 'utf8');

/** Every policy a host applies to `path`: all blocks whose pattern matches (a host enforces each one). */
function policiesFor(path: string): string[] {
	const out: string[] = [];
	let match = false;
	for (const line of headers.split('\n')) {
		if (/^\//.test(line)) {
			const p = line.trim();
			match = p.endsWith('*') ? path.startsWith(p.slice(0, -1)) : path === p;
		} else if (match) {
			const m = /^\s+Content-Security-Policy:\s*(.*)$/.exec(line);
			if (m) out.push(m[1] as string);
		}
	}
	return out;
}
/** Whether a request to `host` is allowed: every policy that restricts connect-src must list it. */
const mayReach = (path: string, host: string) =>
	policiesFor(path)
		.filter((p) => /connect-src/.test(p))
		.every((p) => (/connect-src ([^;]*)/.exec(p)?.[1] ?? '').includes(host));

const RPC = 'https://rpc-testnet.qore.host';

describe('what each worker may reach', () => {
	it('the two checking workers may reach the gateways', () => {
		expect(mayReach('/_app/immutable/workers/light.worker-abc.js', RPC)).toBe(true);
		expect(mayReach('/_app/immutable/workers/verify.worker-abc.js', RPC)).toBe(true);
	});
	it('the parser in /pdfjs/ reaches nothing', () => {
		expect(mayReach('/pdfjs/pdf.worker.min.mjs', RPC)).toBe(false);
	});
	// HDR-1: the gateway list was added to the block for EVERY worker. A public chain node accepts writes (a broadcast
	// transaction publishes its bytes for ever), so a worker that holds secrets must not be able to reach one.
	it.fails('HDR-1: the worker that runs the PDF library cannot reach a chain node', () => {
		expect(mayReach('/_app/immutable/workers/pdfThumb.worker-abc.js', RPC)).toBe(false);
	});
	it.fails('HDR-1: the worker that is given the passphrase cannot reach a chain node', () => {
		expect(mayReach('/_app/immutable/workers/argon.worker-abc.js', RPC)).toBe(false);
	});
});

describe('a rotation that cannot be proven because the node lies', () => {
	// run.ts refuses a whole run when any read raised. The rotation read catches its own errors, so a header whose
	// signatures do not verify becomes "unverifiable" inside a result labelled as checked against headers.
	it.fails(
		'HDR-2: a bad header signature during the key-change check is recorded as a failure',
		async () => {
			const ctx = await lightContext({
				client: {
					reader: {
						slotReader: () => async () => {
							throw new Error('unused');
						},
						codeHash: async () => ({ value: new Uint8Array(32), stateHeight: 1, warnings: [] })
					}
				} as never,
				height: 1,
				roomsAddress: `0x${'11'.repeat(20)}`,
				keyStatusAddress: `0x${'22'.repeat(20)}`,
				pinnedCodeHashes: [],
				expected: {} as never,
				rotation: async () => {
					throw new ChainTrustError('INVALID', 'two thirds did not sign');
				}
			});
			await ctx.ctx.reader.rotationConfirmed?.({
				account: 'qor1x',
				rotationTxHash: new Uint8Array(32),
				rotationHeight: 1n,
				newKey: new Uint8Array(4)
			} as never);
			expect(ctx.failures.length).toBeGreaterThan(0);
		}
	);
});
