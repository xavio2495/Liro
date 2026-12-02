// A whole in-memory world for the end-to-end web tests: chain, gateway, real engine and real source.
import type { v2 } from '@liro/envelope';
import { deriveLinkSecretTestProfile } from '@liro/envelope/testing';
import { type GatewayClient, mockGateway } from '@liro/gateway-client';
import { expect } from 'vitest';
import { FakeChain, FLAG } from '../../src/lib/chain/fake.ts';
import { readerFromViews } from '../../src/lib/chain/views.ts';
import type { OutStore } from '../../src/lib/download/outStore.ts';
import { realDocSource } from '../../src/lib/download/realSource.ts';
import { realEngine } from '../../src/lib/send/realEngine.ts';
import { memoryCursor, SendFlow } from '../../src/lib/send/flow.ts';
import type { ResumeStore } from '../../src/lib/send/resumeStore.ts';

export const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
export const noSleep = async () => {};
export const PIN = `0x${'6d'.repeat(32)}`;
export const text = (s: string) => new TextEncoder().encode(s);

export function world(
	roomFlags: number = FLAG.anonDrop,
	o: { gateway?: GatewayClient; outStore?: () => Promise<OutStore> } = {}
) {
	const chain = new FakeChain({ start: BigInt(Math.floor(Date.now() / 1000)) });
	const admin = rnd(20);
	const relayer = rnd(20);
	const roomId = chain.createRoom(admin, rnd(32), { admin, flags: roomFlags, relayers: [relayer] });
	const ctx: v2.RoomContext = {
		chainId: 'qorechain-diana',
		evmChainId: 9800,
		contract: rnd(20),
		roomId,
		appId: 'liro',
		purpose: 'dataroom/doc'
	};
	const gateway =
		o.gateway ?? mockGateway({ config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
	const argon2 = { mKiB: 64, t: 2, p: 1 };
	const engine = realEngine({
		chain,
		gateway,
		room: { ctx, relayer20: relayer },
		argon2,
		deriveSecret: deriveLinkSecretTestProfile
	});
	const source = realDocSource({
		gateway,
		reader: readerFromViews(chain, chain),
		keys: { resolve: async () => null, account20: () => new Uint8Array(20) },
		expected: {
			chainId: ctx.chainId,
			evmChainId: ctx.evmChainId,
			appId: ctx.appId,
			purpose: ctx.purpose
		},
		contract: { address: ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
		deriveSecret: deriveLinkSecretTestProfile,
		...(o.outStore ? { outStore: o.outStore } : {})
	});
	/** A new engine over the same chain and gateway: what a reopened page has (it remembers nothing). */
	const freshEngine = () =>
		realEngine({
			chain,
			gateway,
			room: { ctx, relayer20: relayer },
			argon2,
			deriveSecret: deriveLinkSecretTestProfile
		});
	return { chain, gateway, engine, freshEngine, source, ctx, relayer, admin };
}

export async function send(
	w: ReturnType<typeof world>,
	files: Array<{ name: string; body: string }>,
	o: { passphrase?: boolean; message?: string; resume?: ResumeStore } = {}
) {
	const flow = new SendFlow({
		gateway: w.gateway,
		engine: w.engine,
		cursor: memoryCursor(),
		...(o.resume ? { resume: o.resume } : {}),
		sleep: noSleep
	});
	await flow.init();
	flow.addFiles(
		files.map((f) => ({
			name: f.name,
			size: f.body.length,
			type: 'text/plain',
			read: async () => text(f.body)
		}))
	);
	if (o.passphrase) flow.setPassword(true);
	if (o.message) flow.setMessage(o.message);
	await flow.send();
	expect(flow.state.error).toBeNull();
	expect(flow.state.phase).toBe('done');
	const r = flow.state.result as NonNullable<typeof flow.state.result>;
	const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
	return { docId: m[1] as string, fragment: m[2] as string, passphrase: r.passphrase, flow };
}
