import { type DocRecord, type RoomReader, viemHttpOptions } from '@liro/envelope';
import {
	BaseError,
	ContractFunctionRevertedError,
	createPublicClient,
	hexToBytes,
	http,
	keccak256,
	type PublicClient
} from 'viem';
import { ROOM_ABI } from './abi.ts';
import {
	CACHE_VERSION,
	cacheKey,
	deserializeEvents,
	type LogCache,
	serializeEvents
} from './cache.ts';
import { CONFIG } from './config.ts';
import type { Hex, RoomEvent } from './model.ts';

/** The gateway accepts a `to - from` distance of at most 10,000 blocks per eth_getLogs call; stay inside it. */
export const LOG_SPAN = 9_000n;
/** Log windows read side by side. The public gateway answers 503 under load, so this stays small. */
export const LOG_CONCURRENCY = 3;

export type Client = PublicClient;

/**
 * A read-only client. CCIP-Read is off: a contract the user types must not be able to make this page fetch URLs of
 * the contract's choosing. Timeout and retries are the shared network policy. `batch` groups concurrent calls into
 * one JSON-RPC request (the gateway supports it): used for the many small reads of a grant table.
 */
export function makeClient(evmRpc: string, opts: { batch?: boolean } = {}): Client {
	return createPublicClient({
		ccipRead: false,
		transport: http(evmRpc, {
			...viemHttpOptions(),
			...(opts.batch ? { batch: { batchSize: 50, wait: 10 } } : {})
		})
	});
}

const dianaChecked = new WeakMap<Client, Promise<void>>();
/** Every read path calls this first: an RPC that is not diana (EVM chain 9800) is refused, whichever tab asked. */
export function ensureDiana(client: Client): Promise<void> {
	let p = dianaChecked.get(client);
	if (!p) {
		const mine: Promise<void> = client.getChainId().then((id) => {
			if (id !== CONFIG.evmChainId) {
				throw new Error(
					`RPC reports chain id ${id}; this explorer reads diana (${CONFIG.evmChainId}) only`
				);
			}
		});
		mine.catch(() => {
			// a failed check is retried next time, never cached
			if (dianaChecked.get(client) === mine) dianaChecked.delete(client);
		});
		dianaChecked.set(client, mine);
		p = mine;
	}
	return p;
}

/** The gateway keeps a rolling window of history; asking for older blocks fails with the lowest block it still has. */
export class HistoryPrunedError extends Error {
	constructor(readonly lowestBlock: bigint) {
		super(
			`the gateway no longer has logs before block ${lowestBlock}; blocks before that can only come from this browser's cache`
		);
		this.name = 'HistoryPrunedError';
	}
}

const eventItems = ROOM_ABI.filter((i) => i.type === 'event');

function toEvent(l: {
	eventName?: string;
	args?: unknown;
	blockNumber: bigint | null;
	logIndex: number | null;
	transactionHash: Hex | null;
	blockTimestamp?: bigint | null;
}): RoomEvent | null {
	if (l.blockNumber === null || l.logIndex === null || l.transactionHash === null) return null; // pending logs
	const pos = {
		blockNumber: l.blockNumber,
		logIndex: l.logIndex,
		txHash: l.transactionHash,
		...(l.blockTimestamp != null ? { timestamp: l.blockTimestamp } : {})
	};
	const a = l.args as Record<string, unknown>;
	switch (l.eventName) {
		case 'DocumentRegistered':
			return {
				kind: 'DocumentRegistered',
				docId: a.docId as Hex,
				uploader: a.uploader as Hex,
				manifestHash: a.manifestHash as Hex,
				bodyHash: a.bodyHash as Hex,
				uri: a.uri as string,
				memberSetDigest: a.memberSetDigest as Hex,
				epoch: a.epoch as bigint,
				...pos
			};
		case 'GrantIssued':
			return {
				kind: 'GrantIssued',
				docId: a.docId as Hex,
				recipient: a.recipient as Hex,
				bodyHash: a.bodyHash as Hex,
				uri: a.uri as string,
				epoch: a.epoch as bigint,
				expiry: a.expiry as bigint,
				...pos
			};
		case 'Accessed':
			return {
				kind: 'Accessed',
				docId: a.docId as Hex,
				recipient: a.recipient as Hex,
				bodyHash: a.bodyHash as Hex,
				epoch: a.epoch as bigint,
				...pos
			};
		case 'Revoked':
			return {
				kind: 'Revoked',
				docId: a.docId as Hex,
				recipient: a.recipient as Hex,
				epoch: a.epoch as bigint,
				...pos
			};
		default:
			return null;
	}
}

export interface ReadOptions {
	onProgress?: (done: number, total: number) => void;
	/** Windows in flight at once (default 3). */
	concurrency?: number;
	signal?: AbortSignal;
}

/** Run `fn` over `items` with at most `n` in flight, stopping at the first failure or an abort. */
async function pool<T>(
	items: readonly T[],
	n: number,
	signal: AbortSignal | undefined,
	fn: (x: T, i: number) => Promise<void>
) {
	let next = 0;
	let failed = false;
	await Promise.all(
		Array.from({ length: Math.min(Math.max(1, n), items.length) }, async () => {
			while (!failed && next < items.length) {
				if (signal?.aborted) throw signal.reason ?? new Error('aborted');
				const i = next++;
				try {
					await fn(items[i] as T, i);
				} catch (e) {
					failed = true;
					throw e;
				}
			}
		})
	);
}

const PRUNED = /lowest height is (\d+)/;

/** Every room event in [fromBlock, toBlock], read in windows of LOG_SPAN blocks, a few at a time. No ceiling on the range. */
export async function readRoomEvents(
	client: Client,
	contract: Hex,
	fromBlock: bigint,
	toBlock: bigint,
	opts: ReadOptions = {}
): Promise<RoomEvent[]> {
	await ensureDiana(client);
	if (fromBlock > toBlock) return [];
	const windows: Array<[bigint, bigint]> = [];
	for (let start = fromBlock; start <= toBlock; start += LOG_SPAN) {
		windows.push([start, start + LOG_SPAN - 1n > toBlock ? toBlock : start + LOG_SPAN - 1n]);
	}
	const found: RoomEvent[][] = windows.map(() => []);
	let done = 0;
	await pool(windows, opts.concurrency ?? LOG_CONCURRENCY, opts.signal, async ([start, end], i) => {
		let logs;
		try {
			logs = await client.getLogs({
				address: contract,
				events: eventItems,
				fromBlock: start,
				toBlock: end
			});
		} catch (e) {
			const m = PRUNED.exec(
				e instanceof Error ? `${e.message} ${(e as { details?: string }).details ?? ''}` : ''
			);
			if (m) throw new HistoryPrunedError(BigInt(m[1] as string));
			throw e;
		}
		found[i] = logs.flatMap((l) => {
			const e = toEvent(l as Parameters<typeof toEvent>[0]);
			return e ? [e] : [];
		});
		opts.onProgress?.(++done, windows.length);
	});
	return found.flat();
}

export interface LoadResult {
	events: RoomEvent[];
	/** How many of the events came from this browser's cache instead of the gateway. */
	fromCache: number;
}

/**
 * Read the room's events from `start` to `head`, using the cache for the part already read. A cache that does not
 * cover `start`, or that is damaged, is ignored. `refresh` rereads everything from the gateway.
 */
export async function loadRoomEvents(
	client: Client,
	contract: Hex,
	start: bigint,
	head: bigint,
	opts: ReadOptions & { cache?: LogCache | null; refresh?: boolean } = {}
): Promise<LoadResult> {
	const key = cacheKey(CONFIG.evmChainId, contract);
	let events: RoomEvent[] = [];
	let from = start;
	if (opts.cache && !opts.refresh) {
		const c = await opts.cache.get(key);
		const cached = c && c.version === CACHE_VERSION ? deserializeEvents(c.events) : null;
		if (c && cached && BigInt(c.fromBlock) <= start && BigInt(c.toBlock) <= head) {
			events = cached;
			from = BigInt(c.toBlock) + 1n;
		}
	}
	const fromCache = events.length;
	const fresh = await readRoomEvents(client, contract, from, head, opts);
	const seen = new Set(events.map((e) => `${e.txHash}:${e.logIndex}`));
	for (const e of fresh) if (!seen.has(`${e.txHash}:${e.logIndex}`)) events.push(e);
	if (opts.cache) {
		await opts.cache.put(key, {
			version: CACHE_VERSION,
			fromBlock: start.toString(),
			toBlock: head.toString(),
			events: serializeEvents(events)
		});
	}
	return { events, fromCache };
}

/** Live status from the contract itself: hasAccess, not getGrant. */
export async function readHasAccess(
	client: Client,
	contract: Hex,
	docId: Hex,
	who: Hex
): Promise<boolean> {
	await ensureDiana(client);
	return client.readContract({
		address: contract,
		abi: ROOM_ABI,
		functionName: 'hasAccess',
		args: [docId, who]
	});
}

export const accessKey = (docId: Hex, recipient: Hex) => `${docId}|${recipient.toLowerCase()}`;

/** hasAccess for many (document, recipient) pairs: a failed call is left out of the answer (the table says unknown). */
export async function readHasAccessMany(
	client: Client,
	contract: Hex,
	pairs: ReadonlyArray<readonly [Hex, Hex]>,
	opts: { concurrency?: number; signal?: AbortSignal } = {}
): Promise<Map<string, boolean>> {
	const out = new Map<string, boolean>();
	await pool(pairs, opts.concurrency ?? 8, opts.signal, async ([docId, who]) => {
		try {
			out.set(accessKey(docId, who), await readHasAccess(client, contract, docId, who));
		} catch {
			/* left unknown */
		}
	});
	return out;
}

export function roomReader(client: Client, contract: Hex): RoomReader {
	return {
		async getDocument(docId): Promise<DocRecord | null> {
			await ensureDiana(client); // the Verify page reads through here, so it is guarded too
			try {
				const [uploader, manifestHash, bodyHash, uri, memberSetDigest, epoch] =
					await client.readContract({
						address: contract,
						abi: ROOM_ABI,
						functionName: 'getDocument',
						args: [docId]
					});
				return {
					uploader,
					manifestHash: hexToBytes(manifestHash),
					bodyHash: hexToBytes(bodyHash),
					uri,
					memberSetDigest: hexToBytes(memberSetDigest),
					epoch
				};
			} catch (err) {
				if (err instanceof BaseError) {
					const revert = err.walk((e) => e instanceof ContractFunctionRevertedError);
					if (
						revert instanceof ContractFunctionRevertedError &&
						revert.data?.errorName === 'UnknownDocument'
					)
						return null;
				}
				throw err; // an RPC failure is never "this document is not registered"
			}
		}
	};
}

/** keccak256 of the runtime code at `contract`, or null if there is no code there. */
export async function readCodeHash(client: Client, contract: Hex): Promise<Hex | null> {
	await ensureDiana(client);
	const code = await client.getCode({ address: contract });
	return !code || code === '0x' ? null : keccak256(code);
}
