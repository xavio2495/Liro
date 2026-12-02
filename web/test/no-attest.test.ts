import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { viemAccountViews, viemRoomsViews } from '../src/lib/chain/viem.ts';

// LiroRooms.attestAccess publishes the caller's address. In a hidden-roster room (the default) that would undo the privacy of the
// member list, so the page must never build it. "Opened" is shown only through signed receipts, which the sponsor batches
// (anchorReceipts reveals only the room, a root, a count and a time window). Only a public-roster room may offer attestAccess,
// labelled "public: shows your address": nothing in the page does that today, and this keeps it so.
const SRC = join(import.meta.dirname, '..', 'src');
function files(dir: string, out: string[] = []): string[] {
	for (const n of readdirSync(dir)) {
		const p = join(dir, n);
		if (statSync(p).isDirectory()) files(p, out);
		else if (/\.(ts|svelte|svx|js)$/.test(n)) out.push(p);
	}
	return out;
}
const source = files(SRC).map((p) => ({ p, s: readFileSync(p, 'utf8') }));

describe('the page never publishes the reader’s address', () => {
	it('no page source names attestAccess, so no flow can build the call', () => {
		const hits = source.filter((f) => /attest\s*access/i.test(f.s)).map((f) => f.p);
		expect(hits).toEqual([]);
	});

	it('the page has no way to send a transaction itself: writes go through the signer', () => {
		const hits = source
			.filter((f) =>
				/\b(writeContract|sendTransaction|sendRawTransaction|walletClient|createWalletClient)\b/.test(
					f.s
				)
			)
			.map((f) => f.p);
		expect(hits).toEqual([]);
	});

	it('every contract call the page’s chain views make is a read from a fixed list', async () => {
		const seen = new Set<string>();
		const client = {
			readContract: (async (a: { functionName: string }) => {
				seen.add(a.functionName);
				// answers shaped enough for each view to finish
				switch (a.functionName) {
					case 'getRoom':
						return [`0x${'00'.repeat(20)}`, 0n, 0, `0x${'00'.repeat(20)}`, `0x${'00'.repeat(32)}`];
					case 'roleIntervalOf':
						return [0, 0n, 0n, 0n, false];
					case 'getDocument':
						return [`0x${'00'.repeat(32)}`, 0n, 0, 0, 0n, 0n, 0n, 0n];
					case 'anchorAt':
						return [`0x${'00'.repeat(32)}`, 0n, 0n, 0];
					case 'logHeadOf':
						return [`0x${'00'.repeat(32)}`, 0n];
					case 'isRevoked':
						return [0n];
					case 'cardsNotBefore':
						return 0n;
					default:
						throw new Error(`an unexpected contract call: ${a.functionName}`);
				}
			}) as never
		};
		const rooms = viemRoomsViews(client, `0x${'11'.repeat(20)}`);
		const r = new Uint8Array(32).fill(1);
		await rooms.getRoom(r);
		await rooms.roleIntervalOf(r, new Uint8Array(20));
		await rooms.getDocument(r, r);
		await rooms.anchorAt(r, r, 0n);
		await rooms.logHeadOf(r);
		await (rooms.revokedAt as NonNullable<typeof rooms.revokedAt>)(r, r, [r]);
		await viemAccountViews(client, { keyStatus: `0x${'22'.repeat(20)}` }).cardsNotBefore?.(
			new Uint8Array(20)
		);
		expect([...seen].sort()).toEqual(
			[
				'anchorAt',
				'cardsNotBefore',
				'getDocument',
				'getRoom',
				'isRevoked',
				'logHeadOf',
				'roleIntervalOf'
			].sort()
		);
		expect(seen.has('attestAccess')).toBe(false);
	});

	it('the room’s explorer reads only, too', () => {
		const names = source
			.filter((f) => f.p.includes('/lib/room/'))
			.flatMap((f) => [...f.s.matchAll(/functionName:\s*'([A-Za-z]+)'/g)].map((m) => m[1]));
		for (const n of names)
			expect(['hasAccess', 'getDocument', 'getRoom', 'roleOf', 'memberOf'], n).toContain(
				n as string
			);
	});
});
