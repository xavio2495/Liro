import { describe, expect, it } from 'vitest';
import {
	memoryCache,
	serializeEvents,
	deserializeEvents,
	cacheKey
} from '../src/lib/room/cache.ts';
import {
	type Client,
	HistoryPrunedError,
	LOG_CONCURRENCY,
	LOG_SPAN,
	loadRoomEvents,
	makeClient,
	readHasAccessMany,
	readRoomEvents
} from '../src/lib/room/chain.ts';
import type { Hex, RoomEvent } from '../src/lib/room/model.ts';

const CONTRACT = `0x${'20'.repeat(20)}` as Hex;
const DOC = `0x${'d0'.repeat(32)}` as Hex;
const OWNER = `0x${'a4'.repeat(20)}` as Hex;
const H = (n: number) => `0x${n.toString(16).padStart(2, '0').repeat(32)}` as Hex;

/** A fake log the way viem returns it. */
const log = (
	block: number,
	idx: number,
	name: string,
	args: Record<string, unknown>,
	ts?: bigint
) => ({
	eventName: name,
	args,
	blockNumber: BigInt(block),
	logIndex: idx,
	transactionHash: H(block % 250),
	blockTimestamp: ts
});
const registeredArgs = (epoch = 0n) => ({
	docId: DOC,
	uploader: OWNER,
	manifestHash: H(1),
	bodyHash: H(2),
	uri: 'liro:body/x',
	memberSetDigest: H(3),
	epoch
});

interface Spy {
	windows: Array<[bigint, bigint]>;
	inFlight: number;
	peak: number;
}
function client(opts: {
	logs?: (from: bigint, to: bigint) => unknown[];
	delay?: number;
	fail?: (from: bigint) => Error | null;
}) {
	const spy: Spy = { windows: [], inFlight: 0, peak: 0 };
	const c = {
		getChainId: async () => 9800,
		getLogs: async ({ fromBlock, toBlock }: { fromBlock: bigint; toBlock: bigint }) => {
			spy.windows.push([fromBlock, toBlock]);
			spy.inFlight++;
			spy.peak = Math.max(spy.peak, spy.inFlight);
			await new Promise((r) => setTimeout(r, opts.delay ?? 0));
			spy.inFlight--;
			const err = opts.fail?.(fromBlock);
			if (err) throw err;
			return opts.logs?.(fromBlock, toBlock) ?? [];
		},
		readContract: async () => true
	};
	return { client: c as unknown as Client, spy };
}

describe('readRoomEvents', () => {
	it('splits the range into windows inside the gateway limit, with no ceiling on the range', async () => {
		const { client: c, spy } = client({});
		const from = 11_102_467n;
		const to = from + 500n * LOG_SPAN + 17n; // 501 windows: the old explorer refused anything over 400
		await readRoomEvents(c, CONTRACT, from, to);
		expect(spy.windows).toHaveLength(501);
		expect(spy.windows.every(([a, b]) => b - a < 10_000n)).toBe(true);
		// the windows tile the range exactly: no gap, no overlap
		const sorted = [...spy.windows].sort((x, y) => (x[0] < y[0] ? -1 : 1));
		expect(sorted[0]?.[0]).toBe(from);
		expect(sorted.at(-1)?.[1]).toBe(to);
		for (let i = 1; i < sorted.length; i++)
			expect((sorted[i] as [bigint, bigint])[0]).toBe((sorted[i - 1] as [bigint, bigint])[1] + 1n);
	});

	it('reads a few windows side by side, never more than the limit', async () => {
		const { client: c, spy } = client({ delay: 5 });
		await readRoomEvents(c, CONTRACT, 0n, 20n * LOG_SPAN);
		expect(spy.peak).toBeGreaterThan(1);
		expect(spy.peak).toBeLessThanOrEqual(LOG_CONCURRENCY);
		const { client: c2, spy: s2 } = client({ delay: 5 });
		await readRoomEvents(c2, CONTRACT, 0n, 20n * LOG_SPAN, { concurrency: 1 });
		expect(s2.peak).toBe(1);
	});

	it('takes the block time from the log and keeps events from different windows', async () => {
		const { client: c } = client({
			logs: (from) =>
				from === 0n
					? [log(5, 0, 'DocumentRegistered', registeredArgs(), 1_800_000_005n)]
					: [log(Number(from) + 2, 1, 'Revoked', { docId: DOC, recipient: OWNER, epoch: 0n })]
		});
		const events = await readRoomEvents(c, CONTRACT, 0n, 2n * LOG_SPAN);
		expect(events.map((e) => e.kind).sort()).toEqual(['DocumentRegistered', 'Revoked', 'Revoked']);
		const reg = events.find((e) => e.kind === 'DocumentRegistered');
		expect(reg?.timestamp).toBe(1_800_000_005n);
		expect(events.find((e) => e.kind === 'Revoked')?.timestamp).toBeUndefined();
	});

	it('drops pending logs', async () => {
		const { client: c } = client({
			logs: () => [
				{ ...log(5, 0, 'Revoked', { docId: DOC, recipient: OWNER, epoch: 0n }), blockNumber: null }
			]
		});
		expect(await readRoomEvents(c, CONTRACT, 0n, 10n)).toEqual([]);
	});

	it('reports progress and stops on an abort', async () => {
		const progress: number[] = [];
		const { client: c, spy } = client({ delay: 2 });
		await readRoomEvents(c, CONTRACT, 0n, 6n * LOG_SPAN, { onProgress: (d) => progress.push(d) });
		expect(progress.at(-1)).toBe(7);
		const ctl = new AbortController();
		const { client: c2, spy: s2 } = client({
			delay: 2,
			logs: () => {
				ctl.abort(new Error('cancelled'));
				return [];
			}
		});
		await expect(
			readRoomEvents(c2, CONTRACT, 0n, 200n * LOG_SPAN, { signal: ctl.signal })
		).rejects.toThrow('cancelled');
		expect(s2.windows.length).toBeLessThan(20);
		expect(spy.windows.length).toBe(7);
	});

	it("turns the gateway's pruned-history error into HistoryPrunedError naming the lowest block", async () => {
		const { client: c } = client({
			fail: () =>
				new Error(
					'failed to fetch block result from CometBFT: height 8790000 is not available, lowest height is 8790799'
				)
		});
		const err = await readRoomEvents(c, CONTRACT, 8_790_000n, 8_790_100n).catch((e) => e);
		expect(err).toBeInstanceOf(HistoryPrunedError);
		expect((err as HistoryPrunedError).lowestBlock).toBe(8_790_799n);
		// any other failure is passed through unchanged
		const { client: c2 } = client({ fail: () => new Error('503') });
		await expect(readRoomEvents(c2, CONTRACT, 0n, 5n)).rejects.toThrow('503');
	});
});

describe('the log cache', () => {
	const ev = (block: number, idx = 0): RoomEvent => ({
		kind: 'DocumentRegistered',
		...registeredArgs(),
		blockNumber: BigInt(block),
		logIndex: idx,
		txHash: H(block % 250),
		timestamp: 1_800_000_000n + BigInt(block)
	});

	it('round-trips events through storage, bigints included', () => {
		const events = [ev(5), { ...ev(6), timestamp: undefined } as RoomEvent];
		const back = deserializeEvents(serializeEvents(events));
		expect(back).toEqual(
			events
				.map((e) => ({ ...e }))
				.map((e) => (e.timestamp === undefined ? (({ timestamp: _t, ...r }) => r)(e) : e))
		);
	});

	it('treats damaged storage as a miss, never a throw or a half-read', () => {
		expect(deserializeEvents([{ kind: 'Nope' }])).toBeNull();
		expect(
			deserializeEvents([
				{ kind: 'Revoked', docId: 'x', txHash: 'y', logIndex: 0, blockNumber: 'abc' }
			])
		).toBeNull();
		expect(
			deserializeEvents([
				{ kind: 'Revoked', docId: 'x', txHash: 'y', logIndex: 'zero', blockNumber: '5' } as never
			])
		).toBeNull();
	});

	it('scans only what is new, merges without duplicates, and saves the new head', async () => {
		const cache = memoryCache();
		const first = client({
			logs: (from) =>
				from === 100n ? [log(105, 0, 'DocumentRegistered', registeredArgs(), 7n)] : []
		});
		const r1 = await loadRoomEvents(first.client, CONTRACT, 100n, 200n, { cache });
		expect(r1.events).toHaveLength(1);
		expect(r1.fromCache).toBe(0);

		const second = client({
			logs: (from) =>
				from === 201n
					? [log(250, 0, 'Revoked', { docId: DOC, recipient: OWNER, epoch: 0n }, 9n)]
					: []
		});
		const r2 = await loadRoomEvents(second.client, CONTRACT, 100n, 300n, { cache });
		expect(r2.fromCache).toBe(1);
		expect(r2.events).toHaveLength(2);
		expect(second.spy.windows[0]?.[0]).toBe(201n); // nothing below the cached head is read again
		const saved = await cache.get(cacheKey(9800, CONTRACT));
		expect(saved?.toBlock).toBe('300');
	});

	it('ignores a cache that does not cover the start block, and bypasses it on refresh', async () => {
		const cache = memoryCache();
		const a = client({ logs: () => [log(150, 0, 'DocumentRegistered', registeredArgs())] });
		await loadRoomEvents(a.client, CONTRACT, 100n, 200n, { cache });
		const earlier = client({});
		await loadRoomEvents(earlier.client, CONTRACT, 50n, 200n, { cache }); // wants blocks the cache never had
		expect(earlier.spy.windows[0]?.[0]).toBe(50n);
		const again = client({});
		await loadRoomEvents(again.client, CONTRACT, 50n, 200n, { cache, refresh: true });
		expect(again.spy.windows[0]?.[0]).toBe(50n);
	});

	it('works without any cache', async () => {
		const c = client({ logs: () => [log(5, 0, 'DocumentRegistered', registeredArgs())] });
		const r = await loadRoomEvents(c.client, CONTRACT, 0n, 10n, { cache: null });
		expect(r).toMatchObject({ fromCache: 0 });
		expect(r.events).toHaveLength(1);
	});
});

describe('readHasAccessMany', () => {
	it('answers every pair, leaves a failed one out, and bounds the calls in flight', async () => {
		let inFlight = 0;
		let peak = 0;
		const c = {
			getChainId: async () => 9800,
			readContract: async ({ args }: { args: [Hex, Hex] }) => {
				inFlight++;
				peak = Math.max(peak, inFlight);
				await new Promise((r) => setTimeout(r, 2));
				inFlight--;
				if (args[1].endsWith('bad'.padEnd(40, '0').slice(0, 40))) throw new Error('503');
				return args[1] !== `0x${'02'.repeat(20)}`;
			}
		} as unknown as Client;
		const who = (n: number) => `0x${n.toString(16).padStart(2, '0').repeat(20)}` as Hex;
		const pairs = Array.from({ length: 20 }, (_, i) => [DOC, who(i + 1)] as const);
		const out = await readHasAccessMany(c, CONTRACT, pairs, { concurrency: 4 });
		expect(out.size).toBe(20);
		expect(out.get(`${DOC}|${who(2).toLowerCase()}`)).toBe(false);
		expect(out.get(`${DOC}|${who(3).toLowerCase()}`)).toBe(true);
		expect(peak).toBeLessThanOrEqual(4);
	});
});

describe('makeClient', () => {
	it('has CCIP-Read off and uses the shared network policy', () => {
		const c = makeClient('https://rpc.example') as unknown as { ccipRead?: unknown };
		expect(c.ccipRead).toBe(false);
	});
});
