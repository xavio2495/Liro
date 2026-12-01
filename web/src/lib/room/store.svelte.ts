// The explorer's state, shared by the Rooms pages. One load per visit: the contract's code hash is checked FIRST, and
// only a contract that passes is read; the log-derived view is shown as soon as the logs are in, and the live
// hasAccess check is on demand (it is one call per grant, so it never blocks the page).
import { SvelteMap } from 'svelte/reactivity';
import {
	type Client,
	ensureDiana,
	loadRoomEvents,
	makeClient,
	readCodeHash,
	readHasAccessMany
} from './chain.ts';
import { indexedDbCache } from './cache.ts';
import { CONFIG, isDefaultContract } from './config.ts';
import { buildRoom, type Hex, type RoomView } from './model.ts';

export type Phase = 'idle' | 'checking' | 'loading' | 'ready' | 'untrusted' | 'error';

export interface RoomState {
	phase: Phase;
	/** What the page is doing, in words, for the status line. */
	progress: string;
	error: string | null;
	contract: string;
	/** The runtime code hash this page trusts for `contract`. */
	pin: string;
	/** The runtime code hash found at `contract`, once read. */
	foundHash: string | null;
	view: RoomView | null;
	head: bigint;
	eventCount: number;
	fromCache: number;
	/** hasAccess answers from the contract, by accessKey(); a missing key means "not asked or unknown". */
	access: SvelteMap<string, boolean>;
	accessBusy: boolean;
}

export const room: RoomState = $state({
	phase: 'idle',
	progress: '',
	error: null,
	contract: CONFIG.contract,
	pin: CONFIG.codeHash,
	foundHash: null,
	view: null,
	head: 0n,
	eventCount: 0,
	fromCache: 0,
	access: new SvelteMap<string, boolean>(),
	accessBusy: false
});

let client: Client | null = null;
let controller: AbortController | null = null;
const getClient = () => (client ??= makeClient(CONFIG.evmRpc));

const isAddr = (s: string): s is Hex => /^0x[0-9a-fA-F]{40}$/.test(s);
const isHash = (s: string) => /^0x[0-9a-fA-F]{64}$/.test(s);

/** The default room, or another one the user names together with the code hash they trust for it. */
export function setTarget(contract: string, pin: string) {
	room.contract = contract.trim();
	room.pin = pin.trim();
}

export function cancelLoad() {
	controller?.abort(new Error('cancelled'));
}

export async function loadRoom(opts: { refresh?: boolean } = {}) {
	cancelLoad();
	const mine = new AbortController();
	controller = mine;
	room.error = null;
	room.foundHash = null;
	room.view = null;
	room.access.clear();
	if (!isAddr(room.contract)) {
		room.phase = 'error';
		room.error = 'The contract must be a 0x address (20 bytes).';
		return;
	}
	if (!isHash(room.pin)) {
		room.phase = 'error';
		room.error = 'The code hash must be 0x followed by 64 hex characters.';
		return;
	}
	const contract = room.contract as Hex;
	try {
		const c = getClient();
		room.phase = 'checking';
		room.progress = 'checking the contract’s code…';
		await ensureDiana(c);
		const found = await readCodeHash(c, contract);
		room.foundHash = found;
		// The code hash comes first. A contract that is not the pinned one is never read: its events could say anything.
		if (!found || found.toLowerCase() !== room.pin.toLowerCase()) {
			room.phase = 'untrusted';
			room.progress = '';
			return;
		}
		room.phase = 'loading';
		room.progress = 'reading the chain head…';
		const head = await c.getBlockNumber();
		const { events, fromCache } = await loadRoomEvents(c, contract, CONFIG.startBlock, head, {
			cache: indexedDbCache(),
			refresh: opts.refresh,
			signal: mine.signal,
			onProgress: (done, total) => (room.progress = `reading logs ${done}/${total}…`)
		});
		if (mine.signal.aborted) return;
		room.head = head;
		room.eventCount = events.length;
		room.fromCache = fromCache;
		room.view = buildRoom(events, BigInt(Math.floor(Date.now() / 1000)));
		room.phase = 'ready';
		room.progress = '';
	} catch (e) {
		if (mine.signal.aborted) {
			room.phase = 'idle';
			room.progress = '';
			return;
		}
		room.phase = 'error';
		room.error = e instanceof Error ? e.message : String(e);
		room.progress = '';
	}
}

/** Ask the contract itself (hasAccess) about the given grants. Slow (one call each), so only on request. */
export async function checkAccess(pairs: ReadonlyArray<readonly [Hex, Hex]>) {
	if (room.phase !== 'ready' || room.accessBusy) return;
	room.accessBusy = true;
	try {
		const got = await readHasAccessMany(getClient(), room.contract as Hex, pairs, {
			signal: controller?.signal
		});
		for (const [k, v] of got) room.access.set(k, v);
	} finally {
		room.accessBusy = false;
	}
}

export const trustedDefault = () => isDefaultContract(room.contract);
