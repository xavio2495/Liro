import { v2 } from '@liro/envelope';
import { deriveLinkSecretTestProfile } from '@liro/envelope/testing';
import { mockGateway } from '@liro/gateway-client';
import { describe, expect, it } from 'vitest';
import { FakeChain, FLAG, ROLE } from '../src/lib/chain/fake.ts';
import { readerFromViews } from '../src/lib/chain/views.ts';
import { DownloadFlow, verdictOf } from '../src/lib/download/model.ts';
import { realDocSource } from '../src/lib/download/realSource.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import { realEngine } from '../src/lib/send/realEngine.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const noSleep = async () => {};
const PIN = `0x${'6d'.repeat(32)}`;
const text = (s: string) => new TextEncoder().encode(s);

function world(roomFlags: number = FLAG.anonDrop) {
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
	const gateway = mockGateway({ config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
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
		deriveSecret: deriveLinkSecretTestProfile
	});
	return { chain, gateway, engine, source, ctx, relayer, admin };
}

async function send(
	w: ReturnType<typeof world>,
	files: Array<{ name: string; body: string }>,
	o: { passphrase?: boolean; message?: string } = {}
) {
	const flow = new SendFlow({
		gateway: w.gateway,
		engine: w.engine,
		cursor: memoryCursor(),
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
	const [, , docId, ...rest] = r.path.split(/[/#]/);
	void rest;
	const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
	return { docId: m[1] as string, fragment: m[2] as string, passphrase: r.passphrase, flow };
}

const open = async (w: ReturnType<typeof world>, docId: string, fragment: string) => {
	const f = new DownloadFlow(w.source, docId, fragment);
	await f.open();
	return f;
};

describe('a real send and a real download, on the in-memory chain and gateway', () => {
	it('a link: sealed in the page, anchored through the relayer, verified, opened and decrypted', async () => {
		const w = world();
		const s = await send(w, [{ name: 'hello.txt', body: 'hello from the page' }], {
			message: 'for you'
		});
		expect(s.fragment).toMatch(/^#l=[A-Za-z0-9_-]{22}&k=[A-Za-z0-9_-]{43}$/);
		const f = await open(w, s.docId, s.fragment);
		expect(f.state.phase).toBe('ready');
		expect(verdictOf(f.state.view as NonNullable<typeof f.state.view>)).toBe('authentic');
		expect(f.state.view).toMatchObject({ kind: 'ok', sender: null, requiresPassword: false });
		expect(f.state.contents?.files).toEqual([{ name: 'hello.txt', size: 19 }]);
		expect(f.state.contents?.message).toBe('for you');
		await f.download();
		expect(f.state.phase).toBe('saved');
		expect(await f.state.files[0]?.blob.text()).toBe('hello from the page');
	});

	it('several files come back as one zip', async () => {
		const w = world();
		const s = await send(w, [
			{ name: 'a.txt', body: 'aaa' },
			{ name: 'b.txt', body: 'bbbb' }
		]);
		const f = await open(w, s.docId, s.fragment);
		expect(f.state.contents?.files.map((x) => x.name)).toEqual(['a.txt', 'b.txt']);
		await f.download();
		expect(f.state.files.map((x) => x.name)).toEqual(['liro-files.zip']);
	});

	it('a passphrase link locks until the right passphrase; a wrong one is refused with the same sentence', async () => {
		const w = world();
		const s = await send(w, [{ name: 'secret.txt', body: 'top secret' }], { passphrase: true });
		const f = await open(w, s.docId, s.fragment);
		expect(f.state.phase).toBe('locked');
		await f.submitPassword('wrong-wrong-wrong-wrong-wrong-wrong-wrong');
		expect(f.state.phase).toBe('locked');
		expect(f.state.passwordError).toBeTruthy();
		await f.submitPassword(s.passphrase as string);
		expect(f.state.phase).toBe('ready');
		await f.download();
		expect(await f.state.files[0]?.blob.text()).toBe('top secret');
	});

	it('a link cut off before its key is incomplete, and nothing is wrong with the file', async () => {
		const w = world();
		const s = await send(w, [{ name: 'a.txt', body: 'x' }]);
		const f = await open(w, s.docId, s.fragment.replace(/&k=.*/, ''));
		expect(f.state.phase).toBe('incomplete');
	});

	it('a document the chain never recorded is not shown as authentic', async () => {
		const w = world();
		const s = await send(w, [{ name: 'a.txt', body: 'x' }]);
		// a second, empty world has the same gateway but a chain that knows nothing
		const other = world();
		const source = realDocSource({
			gateway: w.gateway,
			reader: readerFromViews(other.chain, other.chain),
			keys: { resolve: async () => null, account20: () => new Uint8Array(20) },
			expected: {
				chainId: w.ctx.chainId,
				evmChainId: w.ctx.evmChainId,
				appId: w.ctx.appId,
				purpose: w.ctx.purpose
			},
			contract: { address: w.ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] }
		});
		const f = new DownloadFlow(source, s.docId, s.fragment);
		await f.open();
		expect(f.state.phase).not.toBe('ready');
		expect(['mismatch', 'unreachable']).toContain(f.state.phase);
	});

	it('an unknown id is expired', async () => {
		const w = world();
		const f = await open(w, '00'.repeat(32), `#l=${'A'.repeat(22)}&k=${'A'.repeat(43)}`);
		expect(f.state.phase).toBe('expired');
	});

	it('a room that does not allow anonymous senders refuses to record', async () => {
		const w = world(0);
		const flow = new SendFlow({
			gateway: w.gateway,
			engine: w.engine,
			cursor: memoryCursor(),
			sleep: noSleep
		});
		await flow.init();
		flow.addFiles([{ name: 'a.txt', size: 1, read: async () => text('x') }]);
		await flow.send();
		// the signer is an anonymous key; the chain accepts the anchor (the relayer may), the VERIFIER refuses the signer
		const r = flow.state.result;
		expect(r).not.toBeNull();
		if (r) {
			const m = /^\/d\/([0-9a-f]{64})(#.*)$/.exec(r.path) as RegExpExecArray;
			const f = await open(w, m[1] as string, m[2] as string);
			expect(f.state.phase).toBe('mismatch');
			expect(
				f.state.view?.kind === 'mismatch' && f.state.view.proof.some((c) => c.status === 'fail')
			).toBe(true);
		}
	});
});

void ROLE;
