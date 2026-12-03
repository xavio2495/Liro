// The services the Send and download screens talk to. While the real gateway, sealing engine and verifier are not
// deployed, this is a set of in-memory test doubles, and the pages say so on screen (DemoBanner). Switching to the real
// ones is this file only: `USING_MOCK` becomes false and the three factories below return the real implementations.
import { getVault } from './vault/session.ts';
import { policyFetch, profileFromEnv, v2 } from '@liro/envelope';
import { type GatewayClient, httpGateway, mockGateway } from '@liro/gateway-client';
import { mockDocSource } from './download/mockSource.ts';
import type { DocSource } from './download/model.ts';
import { FakeChain, FLAG } from './chain/fake.ts';
import { readerFromViews } from './chain/views.ts';
import { browserOutStore, type OutStore } from './download/outStore.ts';
import { realDocSource } from './download/realSource.ts';
import type { VerifyContextV2 } from './verify/v2page.ts';
import { httpRelay, mockRelay, type RelayClient } from './relay/client.ts';
import { MockLibrary } from './mock/library.ts';
import { mockEngine, type SendEngine } from './send/engine.ts';
import { realEngine } from './send/realEngine.ts';
import { liveChain, type LiveChain } from './chain/live.ts';
import { peopleEngine, sendOnChain } from './send/peopleEngine.ts';
import { PeopleSetup } from './send/peopleSetup.ts';
import { SignerSession } from './send/signerSession.ts';

const env = import.meta.env as Record<string, string | undefined>;

/**
 * The network profile has a deployed V2 contract. With a storage service named by the build (VITE_LIRO_GATEWAY) the pages read
 * the REAL chain and the REAL service; without either, they stay on the in-memory demo and say so.
 */
const HAS_ROOMS_DEPLOYMENT = liveChain() !== null;

/** The real chain, read-only, for this build's network profile (null while the profile has no V2 deployment). */
export function getLiveChain(): LiveChain | null {
	return liveChain();
}

/**
 * True while any of the services is a stand-in (the gateway or the chain): the pages say so on screen. A build can force
 * the real gateway with VITE_LIRO_GATEWAY=<url>, but the chain stays the in-memory model until the contract is deployed.
 */
export const USING_MOCK = !env.VITE_LIRO_GATEWAY || !HAS_ROOMS_DEPLOYMENT;
/** This build sends for real, so the demo is a path of its own, for a visitor with no signer. */
export const CAN_TRY_DEMO = !USING_MOCK;

let gateway: GatewayClient | undefined;
const library = new MockLibrary();
let docSource: DocSource | undefined;
let relay: RelayClient | undefined;
let out: Promise<OutStore> | undefined;
let engine: SendEngine | undefined;

/** A real storage service is configured for this build (VITE_LIRO_GATEWAY). */
export const HAS_REAL_GATEWAY = !!env.VITE_LIRO_GATEWAY;
let realGateway: GatewayClient | undefined;
const getRealGateway = (): GatewayClient | null => {
	if (!env.VITE_LIRO_GATEWAY) return null;
	realGateway ??= httpGateway(env.VITE_LIRO_GATEWAY, policyFetch());
	return realGateway;
};
let sendingForReal = false;
/** The send page asks for the real storage service while a people send is fully set up; everything else stays on the demo. */
export function setSendingForReal(on: boolean) {
	sendingForReal = on && HAS_REAL_GATEWAY;
}

/** Sending by link needs a room that takes anonymous drops, which this network does not have yet. */
export class LinkNeedsDropRoom extends Error {
	get userMessage(): string {
		return this.message;
	}
	constructor() {
		super('Sending by link is not set up on this network yet. Choose specific people instead.');
		this.name = 'LinkNeedsDropRoom';
	}
}

let standIn: GatewayClient | undefined;
/** The in-memory stand-in for the storage service, which the demo uses: nothing given to it leaves this tab. */
export const getDemoGateway = (): GatewayClient =>
	(standIn ??= mockGateway({ config: { partSize: 1024 * 1024 } }));

export function getGateway(): GatewayClient {
	if (!gateway) {
		const base = USING_MOCK
			? getDemoGateway()
			: httpGateway(env.VITE_LIRO_GATEWAY as string, policyFetch());
		// one object for the whole page: each call goes to the real service only while a real people send is set up
		gateway = new Proxy(base, {
			get(target, key) {
				const real = sendingForReal ? getRealGateway() : null;
				const g = (real ?? target) as unknown as Record<string | symbol, unknown>;
				const v = g[key];
				return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(g) : v;
			}
		});
	}
	return gateway;
}

let people: PeopleSetup | undefined;
/** The signer connection, the room and the recipients' cards for a send to specific people. */
export function getPeopleSetup(): PeopleSetup {
	people ??= new PeopleSetup({
		session: new SignerSession({ origin: location.origin }),
		chainId: liveChain()?.profile.chainId ?? 'qorechain-diana',
		hasRealGateway: HAS_REAL_GATEWAY,
		views: liveChain()?.views ?? null
	});
	return people;
}

const PIN = `0x${'6d'.repeat(32)}`;
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/**
 * The demo's world: an in-memory room contract with an anonymous-drop room and one relayer, the real sealing engine and
 * the real verifier on top of it. Lives for the page session; a reload forgets it, as a demo should.
 */
function demoWorld() {
	const chain = new FakeChain();
	const admin = rnd(20);
	const relayer20 = rnd(20);
	const roomId = chain.createRoom(admin, rnd(32), {
		admin,
		flags: FLAG.anonDrop,
		relayers: [relayer20]
	});
	const ctx = {
		chainId: 'qorechain-diana',
		evmChainId: 9800,
		contract: rnd(20),
		roomId,
		appId: 'liro',
		purpose: 'dataroom/doc'
	};
	return { chain, relayer20, ctx };
}
let world: ReturnType<typeof demoWorld> | undefined;
const demo = () => (world ??= demoWorld());

/** Documents the demo path made in this tab: their pages read the demo's stand-ins, never the real service. */
const demoDocs = new Set<string>();
const isCanned = (docId: string) => docId.startsWith('demo-') || library.get(docId) !== undefined;
/** Whether a document is a stand-in, so its pages say so. */
export const isDemoDoc = (docId: string) => USING_MOCK || isCanned(docId) || demoDocs.has(docId);

let demoEngine: SendEngine | undefined;
/** The demo path's engine: the real sealing code over the stand-in service and room. It sends by link only. */
export function getDemoEngine(): SendEngine {
	if (demoEngine) return demoEngine;
	const w = demo();
	const link = realEngine({
		chain: w.chain,
		gateway: getDemoGateway(),
		room: { ctx: w.ctx, relayer20: w.relayer20 }
	});
	demoEngine = {
		needsRecord: true,
		seal: link.seal,
		record: async (sealed, signal, ctx) => {
			const recorded = await link.record(sealed, signal, ctx);
			demoDocs.add(sealed.docId);
			return recorded;
		}
	};
	return demoEngine;
}

export function getEngine(): SendEngine {
	if (engine) return engine;
	const mock = mockEngine({ recordDelayMs: 900, library });
	const w = demo();
	const real = realEngine({
		chain: w.chain,
		gateway: getGateway(),
		room: { ctx: w.ctx, relayer20: w.relayer20 }
	});
	// a link goes through the real envelope code; sending to people needs the local signer and stays a demo
	// a send to people goes through the signer onto the real chain; it is built at the moment of sending, from what the person set up
	const toPeople = () => {
		const setup = getPeopleSetup();
		const bridge = setup.session.bridge;
		const g = getRealGateway();
		if (!setup.ready || !bridge || !setup.room || !g || !setup.views)
			throw new Error(setup.blockers()[0] ?? 'This send is not set up.');
		return peopleEngine({
			bridge,
			room: setup.room,
			recipients: setup.cards.map((c) => c.bytes),
			gateway: g,
			views: setup.views,
			onWaiting: (step) => setup.setWaiting(step)
		});
	};
	engine = {
		needsRecord: true,
		// a link send kept by a build that was all demo must not go on to the real service: it was promised not to be uploaded
		...(USING_MOCK ? {} : { canResume: (sealed) => sealed.fragment === '' }),
		seal: (req, signal, spool) => {
			if (req.mode === 'link' && !USING_MOCK) throw new LinkNeedsDropRoom();
			return req.mode === 'link'
				? real.seal(req, signal, spool)
				: toPeople().seal(req, signal, spool);
		},
		// only a send to people is ever published on the real chain, and reading it needs no signer
		onChain: async (sealed) => {
			const views = liveChain()?.views;
			if (!views) throw new Error('this build reads no chain');
			return sendOnChain(views, sealed);
		},
		// the mock's links carry `#k=` only; the real engine's carry `#l=`; a send to people has no fragment
		record: (sealed, signal, ctx) =>
			sealed.fragment.startsWith('#l=')
				? real.record(sealed, signal, ctx)
				: sealed.fragment === ''
					? toPeople().record(sealed, signal, ctx)
					: mock.record(sealed, signal, ctx)
	};
	return engine;
}

export function getDocSource(): DocSource {
	if (docSource) return docSource;
	const mock = mockDocSource({ gateway: getDemoGateway(), library });
	const w = demo();
	// the real reading code, over the real service and chain, or over the demo's stand-ins
	const reading = (gateway: GatewayClient, onChain: boolean) =>
		realDocSource({
			gateway,
			reader: readerFromViews(w.chain, w.chain),
			keys: { resolve: async () => null, account20: () => new Uint8Array(20) },
			expected: {
				chainId: w.ctx.chainId,
				evmChainId: w.ctx.evmChainId,
				appId: w.ctx.appId,
				purpose: w.ctx.purpose
			},
			contract: { address: w.ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
			// the real chain, checked for its network and its contract each time
			...(onChain
				? {
						resolve: async () =>
							await (liveChain() as NonNullable<ReturnType<typeof liveChain>>).verifyContext()
					}
				: {}),
			// a document with no link opens through the person's own signer
			member: { bridge: () => getPeopleSetup().session.bridge, vault: getVault },
			// decrypted files are written to disk as they verify, so a very large download never sits in memory
			outStore: () => (out ??= browserOutStore())
		});
	const main = reading(getGateway(), !USING_MOCK);
	// a document the demo path made is read where it was made (in an all-demo build that is the same place)
	const demoRead = USING_MOCK ? main : reading(getDemoGateway(), false);
	const real = (id: string) => (demoDocs.has(id) ? demoRead : main);
	// the fixed demo ids and anything the mock engine "sent" stay on the mock; everything else goes through the real code
	docSource = {
		lookup: (id, f) => (isCanned(id) ? mock.lookup(id, f) : real(id).lookup(id, f)),
		unlock: (id, f, p) => (isCanned(id) ? mock.unlock(id, f, p) : real(id).unlock(id, f, p)),
		fetchFiles: (id, f, o) =>
			isCanned(id) ? mock.fetchFiles(id, f, o) : real(id).fetchFiles(id, f, o),
		// what only real documents can do (the demo's canned ones cannot): forwarded, never silently dropped
		canFetchOne: (id) => !isCanned(id),
		fetchOne: (id, f, i, o) => {
			if (isCanned(id)) return Promise.reject(new Error('not available for a demo document'));
			return (real(id).fetchOne as NonNullable<DocSource['fetchOne']>)(id, f, i, o);
		},
		previews: (id, f) =>
			isCanned(id)
				? Promise.resolve(new Map())
				: (real(id).previews as NonNullable<DocSource['previews']>)(id, f),
		release: (id) => {
			if (!isCanned(id)) real(id).release?.(id);
		}
	};
	return docSource;
}

/** The relay's address for this build (VITE_LIRO_RELAY, else the network profile's), or null when there is none. */
export function relayBase(): string | null {
	const profile = profileFromEnv({
		LIRO_NETWORK: env.VITE_LIRO_NETWORK,
		LIRO_I_UNDERSTAND_MAINNET: env.VITE_LIRO_I_UNDERSTAND_MAINNET
	});
	return env.VITE_LIRO_RELAY ?? profile.services.relay ?? null;
}

let demoRelay: RelayClient | undefined;
/** The demo path's email service: a stand-in that sends nothing, whatever relay the build names. */
export const getDemoRelay = (): RelayClient => (demoRelay ??= mockRelay());

/** The email relay: the real one when a build names it (VITE_LIRO_RELAY), else an in-memory demo. */
export function getRelay(): RelayClient {
	relay ??= env.VITE_LIRO_RELAY ? httpRelay(env.VITE_LIRO_RELAY) : mockRelay();
	return relay;
}

/**
 * The context for one dropped version-2 file. A file made by this tab's demo names the demo's contract and is checked against the
 * demo world, and the page must say so. Every other file is checked against the live chain (contract and network verified first);
 * only a build with no deployment falls back to the demo world, where a real file does not pass.
 */
export async function getVerifyContextFor(
	envelope: Uint8Array,
	deps: { live?: () => LiveChain | null; demoContext?: () => VerifyContextV2 } = {}
): Promise<{ ctx: VerifyContextV2; demo: boolean }> {
	const demoContext = (deps.demoContext ?? getVerifyContext)();
	const m = v2.decodeManifest(v2.decodeEnvelopeV2(envelope).manifestBytes);
	if (v2.equalCt(m.contract, demoContext.contract.address)) return { ctx: demoContext, demo: true };
	const live = (deps.live ?? liveChain)();
	if (!live) return { ctx: demoContext, demo: true };
	return { ctx: await live.verifyContext(), demo: false };
}

/** What the Verify page checks a version-2 file against: the demo world until the room contract is deployed. */
export function getVerifyContext(): VerifyContextV2 {
	const w = demo();
	return {
		reader: readerFromViews(w.chain, w.chain),
		keys: { resolve: async () => null, account20: () => new Uint8Array(20) },
		expected: {
			chainId: w.ctx.chainId,
			evmChainId: w.ctx.evmChainId,
			appId: w.ctx.appId,
			purpose: w.ctx.purpose
		},
		contract: { address: w.ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] }
	};
}
