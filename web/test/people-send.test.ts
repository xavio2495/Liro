import { v2 } from '@liro/envelope';
import { mockGateway } from '@liro/gateway-client';
import { mldsa87 } from '@qorechain/pqc';
import { generateSealKeys, recipientCardText, recipientOf } from '@qorechain/qoreseal';
import { addressFromBytes } from '@qorechain/qoresign';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { b64u, unb64u } from '../src/lib/bridge/crypto.ts';
import { BridgeClient } from '../src/lib/bridge/client.ts';
import { FakeChain } from '../src/lib/chain/fake.ts';
import {
	DifferentVersionRecorded,
	NotConfirmed,
	peopleEngine
} from '../src/lib/send/peopleEngine.ts';
import { memoryCursor, SendFlow } from '../src/lib/send/flow.ts';
import { bridgeDouble, CODE, type Route } from './support/bridgeDouble.ts';
import { noSleep, text } from './support/world.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const T = BigInt(Math.floor(Date.now() / 1000));

// A sender, a room that lets the sender upload, one recipient with a card, and a signer that does what the real one does with the
// envelope's own functions: begin gives key schedules, finish builds and signs, anchor sends the sender's anchor.
function signerWorld(
	o: {
		anchorAnswer?: boolean | 'pending';
		landAnchor?: boolean;
		otherHash?: boolean;
		noVerifier?: boolean;
	} = {}
) {
	const chain = new FakeChain({ start: T });
	const admin = rnd(20);
	const sender = { a20: rnd(20), kp: mldsa87.keygen() };
	const senderAddr = addressFromBytes(sender.a20).bech32;
	const room = chain.createRoom(admin, rnd(32), { admin, uploaders: [sender.a20] });
	const ctx: v2.RoomContext = {
		chainId: 'qorechain-diana',
		evmChainId: 9800,
		contract: rnd(20),
		roomId: room,
		appId: 'liro',
		purpose: 'dataroom/doc'
	};
	const member = { a20: rnd(20), keys: generateSealKeys(), kp: mldsa87.keygen() };
	const memberAddr = addressFromBytes(member.a20).bech32;
	const kemKeyId = new Uint8Array(
		createHash('sha3-256').update(member.keys.mlkemPublicKey).digest()
	);
	const card = v2.encodeCardV2(
		v2.signCardV2(member.kp.secretKey, {
			account: memberAddr,
			chainId: ctx.chainId,
			evmChainId: ctx.evmChainId,
			cardText: recipientCardText({
				chainId: ctx.chainId,
				address: memberAddr,
				mlkemKeySha3: hex(kemKeyId),
				x25519PublicKey: hex(member.keys.x25519PublicKey as Uint8Array),
				issuedAt: '2026-12-01T00:00:00Z'
			}),
			kemKeyId,
			kemRegisteredHeight: 1n,
			issuedAt: T - 100n,
			expiresAt: T + 86_400n,
			seq: 1n,
			displayName: 'Member'
		})
	);
	const states = new Map<string, v2.SealState>();
	const signed = new Map<string, { docId: Uint8Array; epoch: bigint; manifestHash: Uint8Array }>();
	const calls: string[] = [];
	const verifier = createHash('sha256').update(rnd(32)).digest('hex');
	const wire = (s: v2.KeySchedule) => ({
		encKey: b64u(s.encKey),
		noncePrefix: b64u(s.noncePrefix)
	});
	const routes: Record<string, Route> = {
		'/v2/seal/begin': (_b, meta) => {
			calls.push('begin');
			const { state, pageKeys } = v2.beginSeal({
				ctx,
				signerRef: { kind: 1, account: senderAddr },
				privacy: 1
			});
			const id = hex(rnd(8));
			states.set(id, state);
			return {
				result: {
					sealId: id,
					bodyCtx: b64u(pageKeys.bodyCtx),
					salt: b64u(pageKeys.salt),
					sealed: meta.seal({
						body: wire(pageKeys.body),
						fileIndex: wire(pageKeys.fileIndex),
						thumbs: Object.fromEntries(
							Object.entries(pageKeys.thumbs).map(([i, s]) => [i, wire(s)])
						)
					})
				}
			};
		},
		'/v2/seal/finish': async (b, meta) => {
			calls.push('finish');
			const state = states.get(b.sealId as string) as v2.SealState;
			const d = (x: { sizePadded: number; root: string }) => ({
				sizePadded: x.sizePadded,
				root: unb64u(x.root, 32)
			});
			const body = b.body as {
				chunkCount: number;
				sizePadded: number;
				root: string;
				indexHash: string;
			};
			const recipients: v2.Recipient[] = (b.recipients as Array<{ card: string }>).map((r) => {
				const bytes = unb64u(r.card);
				return {
					address: v2.decodeCardV2(bytes).account,
					recipient: recipientOf(member.keys),
					cardHash: v2.cardV2Hash(bytes),
					cardBytes: bytes,
					expiresAt: 0n
				};
			});
			const done = await v2.finishSeal(
				state,
				{
					body: {
						chunkCount: body.chunkCount,
						sizePadded: body.sizePadded,
						root: unb64u(body.root, 32),
						indexHash: unb64u(body.indexHash, 32)
					},
					fileCount: b.fileCount as number,
					...(b.fileIndex ? { fileIndex: d(b.fileIndex as never) } : {}),
					thumbs: (
						(b.thumbs ?? []) as Array<{ index: number; sizePadded: number; root: string }>
					).map((t) => ({ index: t.index, ...d(t) })),
					recipients,
					bodyUris: []
				},
				(m) => mldsa87.sign(sender.kp.secretKey, m, { hedged: true })
			);
			signed.set(hex(done.manifestHash), {
				docId: done.docId,
				epoch: done.manifest.epoch,
				manifestHash: done.manifestHash
			});
			const rb = done.rosterBlob;
			return {
				result: {
					manifest: b64u(done.manifestBytes),
					manifestHash: hex(done.manifestHash),
					envelope: b64u(done.envelopeBytes),
					docId: hex(done.docId),
					epoch: done.manifest.epoch.toString(),
					memberRoot: hex(done.manifest.memberRoot),
					recipients: done.manifest.members.length,
					...(o.noVerifier ? {} : { memberFetchVerifier: verifier }),
					...(rb && 'chunks' in rb
						? { rosterBlob: { chunks: rb.chunks.map((c) => b64u(c)) } }
						: {}),
					sealed: meta.seal({ roomTagKeys: {}, linkFetchTokens: [] })
				}
			};
		},
		'/v2/anchor': (b) => {
			calls.push('anchor');
			const hash = unb64u(b.manifestHash as string, 32);
			const rec = signed.get(hex(hash));
			if (!rec)
				return {
					status: 400,
					error: { code: 'NOT_SIGNED_HERE', message: 'not signed in this session' }
				};
			if (o.landAnchor !== false)
				chain.anchor(sender.a20, {
					roomId: room,
					docId: rec.docId,
					epoch: rec.epoch,
					manifestHash: o.otherHash ? rnd(32) : rec.manifestHash,
					prevManifestHash: new Uint8Array(32),
					formatVersion: 2
				});
			return {
				result: {
					txHash: `0x${'cd'.repeat(32)}`,
					block: 7,
					attempts: 1,
					anchoredMatches: o.anchorAnswer ?? true
				}
			};
		}
	};
	return { chain, room, card, routes, calls, senderAddr, sender, ctx, verifier };
}

async function run(
	o: Parameters<typeof signerWorld>[0] = {},
	files = [{ name: 'contract.txt', body: 'for the people' }]
) {
	const w = signerWorld(o);
	const d = bridgeDouble({ address: w.senderAddr, routes: w.routes });
	const bridge = new BridgeClient({ base: 'http://127.0.0.1:7777', origin: d.origin, fetch: d.f });
	await bridge.pair(CODE);
	const inner = mockGateway({ config: { partSize: 64 * 1024, maxBlobBytes: 100 * 1024 * 1024 } });
	const inits: Array<Parameters<typeof inner.initUpload>[0]> = [];
	const gateway = {
		...inner,
		initUpload: (req: Parameters<typeof inner.initUpload>[0]) => {
			inits.push(req);
			return inner.initUpload(req);
		}
	} as typeof inner;
	const waiting: string[] = [];
	const engine = peopleEngine({
		bridge,
		room: w.room,
		recipients: [w.card],
		gateway,
		views: w.chain,
		onWaiting: (s) => waiting.push(s),
		sleep: noSleep,
		pollMs: 1,
		maxPolls: 3
	});
	const flow = new SendFlow({ gateway, engine, cursor: memoryCursor(), sleep: noSleep });
	await flow.init();
	flow.addFiles(
		files.map((f) => ({
			name: f.name,
			size: f.body.length,
			type: 'text/plain',
			read: async () => text(f.body)
		}))
	);
	flow.setMode('people');
	flow.addPerson('Member');
	await flow.send();
	return { w, flow, gateway, waiting, d, inits };
}

describe('sending to people through the signer: seal, upload, register, anchor, confirm', () => {
	it('end to end: the signer seals and anchors, the page uploads, registers and confirms on the chain', async () => {
		const { w, flow, gateway, waiting } = await run();
		expect(flow.state.error).toBeNull();
		expect(flow.state.phase).toBe('done');
		expect(w.calls).toEqual(['begin', 'finish', 'anchor']);
		expect(waiting).toEqual(['seal', 'anchor']); // the person is asked twice, in that order
		const r = flow.state.result as NonNullable<typeof flow.state.result>;
		const docId = /^\/d\/([0-9a-f]{64})$/.exec(r.path)?.[1] as string;
		// the chain holds exactly what the gateway was told about
		const onChain = await w.chain.getDocument(w.room, v2.fromHex(docId));
		expect(onChain.status & 0x0f).not.toBe(0);
		const res = await gateway.resolveDoc(docId);
		expect(res.epochs.length).toBe(1);
		expect(res.epochs[0]?.epoch).toBe(0);
		expect(hex(onChain.manifestHash)).toBe(
			(res.epochs[0] as { manifestHash: string }).manifestHash
		);
	});

	it('registers the verifier of the signer for the members, not a hash of anything the page made up', async () => {
		const { w, inits } = await run();
		expect(inits.length).toBe(1);
		for (const b of inits[0]?.blobs ?? []) {
			expect(b.fetchVerifiers).toEqual([{ kind: 'member', id: 'm', h: w.verifier }]);
		}
	});

	it('refuses to go on when the signer gives no member verifier: nothing is uploaded and nothing is anchored', async () => {
		const { w, flow, inits } = await run({ noVerifier: true });
		expect(flow.state.phase).toBe('error');
		expect(flow.state.error?.message).toMatch(/did not give the storage service/);
		expect(inits.length).toBe(0);
		expect(w.calls).toEqual(['begin', 'finish']); // no anchor
	});

	it('a link-less result: no fragment, the people it was sent to open it from their own signer', async () => {
		const { flow } = await run();
		const r = flow.state.result as NonNullable<typeof flow.state.result>;
		expect(r.path).toMatch(/^\/d\/[0-9a-f]{64}$/);
	});

	it('the signer saying "pending" is waited for on the chain, and its "true" is not taken without the chain', async () => {
		const pending = await run({ anchorAnswer: 'pending' });
		expect(pending.flow.state.phase).toBe('done');
		const liar = await run({ landAnchor: false });
		expect(liar.flow.state.phase).toBe('error'); // says true, the chain shows nothing
		expect(liar.flow.state.error).toBeTruthy();
	});

	it('refuses to call it recorded when the chain holds a different version', async () => {
		const a = await run({ otherHash: true });
		expect(a.flow.state.phase).toBe('error');
		const b = await run({ anchorAnswer: false, landAnchor: false });
		expect(b.flow.state.phase).toBe('error');
	});

	it('has typed errors for the two ways it can end short', () => {
		expect(new DifferentVersionRecorded().message).toMatch(/different version/i);
		expect(new NotConfirmed().message).toMatch(/not confirmed on QoreChain/);
	});

	it('refuses to send with nobody chosen, and a link send is not its job', async () => {
		const w = signerWorld();
		const d = bridgeDouble({ address: w.senderAddr, routes: w.routes });
		const bridge = new BridgeClient({
			base: 'http://127.0.0.1:7777',
			origin: d.origin,
			fetch: d.f
		});
		await bridge.pair(CODE);
		const gateway = mockGateway({});
		const mk = (recipients: Uint8Array[]) =>
			peopleEngine({ bridge, room: w.room, recipients, gateway, views: w.chain });
		const req = {
			files: [{ name: 'a', size: 1, read: async () => new Uint8Array(1) }],
			mode: 'people' as const,
			people: ['x'],
			ttlDays: 7,
			downloadLimit: null
		};
		await expect(mk([]).seal(req)).rejects.toThrow(/at least one recipient/);
		await expect(mk([w.card]).seal({ ...req, mode: 'link' })).rejects.toThrow(/sends to people/);
		expect(w.calls).toEqual([]); // nothing was asked of the signer
	});
});
