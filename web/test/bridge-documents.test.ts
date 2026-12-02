import { v2 } from '@liro/envelope';
import { mldsa87 } from '@qorechain/pqc';
import { generateSealKeys, recipientCardText, recipientOf } from '@qorechain/qoreseal';
import { addressFromBytes } from '@qorechain/qoresign';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { FakeChain } from '../src/lib/chain/fake.ts';
import { readerFromViews } from '../src/lib/chain/views.ts';
import { BridgeClient, NotYourBridge } from '../src/lib/bridge/client.ts';
import { sealBegin, sealFinish, unwrapDocument } from '../src/lib/bridge/documents.ts';
import { b64u, unb64u } from '../src/lib/bridge/crypto.ts';
import { bridgeDouble, CODE, type Route } from './support/bridgeDouble.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const big = (n: number) => {
	const o = new Uint8Array(n);
	for (let k = 0; k < n; k += 65_536)
		crypto.getRandomValues(o.subarray(k, Math.min(n, k + 65_536)));
	return o;
};
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const PIN = `0x${'6d'.repeat(32)}`;
const T = BigInt(Math.floor(Date.now() / 1000));

// ---- the world: a chain with a room, a sender who may upload, and a member with a card ------------------------------------
const chain = new FakeChain({ start: T });
const admin = rnd(20);
const sender = { a20: rnd(20), kp: mldsa87.keygen() };
const senderAddr = addressFromBytes(sender.a20).bech32;
const room = chain.createRoom(admin, rnd(32), {
	admin,
	uploaders: [sender.a20],
	relayers: [sender.a20]
});
const ctx: v2.RoomContext = {
	chainId: 'qorechain-diana',
	evmChainId: 9800,
	contract: rnd(20),
	roomId: room,
	appId: 'liro',
	purpose: 'dataroom/doc'
};
const memberKp = mldsa87.keygen();
const member = { a20: rnd(20), keys: generateSealKeys(), kp: memberKp };
const memberAddr = addressFromBytes(member.a20).bech32;
const memberCard = (() => {
	const kemKeyId = new Uint8Array(
		createHash('sha3-256').update(member.keys.mlkemPublicKey).digest()
	);
	const text = recipientCardText({
		chainId: ctx.chainId,
		address: memberAddr,
		mlkemKeySha3: hex(kemKeyId),
		x25519PublicKey: hex(member.keys.x25519PublicKey as Uint8Array),
		issuedAt: '2026-12-01T00:00:00Z'
	});
	return v2.encodeCardV2(
		v2.signCardV2(memberKp.secretKey, {
			account: memberAddr,
			chainId: ctx.chainId,
			evmChainId: ctx.evmChainId,
			cardText: text,
			kemKeyId,
			kemRegisteredHeight: 1n,
			issuedAt: T - 100n,
			expiresAt: T + 86_400n,
			seq: 1n,
			displayName: 'Member'
		})
	);
})();
const accounts = new Map([
	[senderAddr, sender.a20],
	[memberAddr, member.a20]
]);
const reader = readerFromViews(chain, chain);
const verifyDeps = {
	reader,
	keys: {
		resolve: async (r: v2.ManifestV2['signer']) =>
			r.kind === 1 && r.account === senderAddr ? sender.kp.publicKey : null,
		account20: (a: string) => accounts.get(a) as Uint8Array
	},
	contract: { address: ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
	expected: {
		chainId: ctx.chainId,
		evmChainId: ctx.evmChainId,
		appId: ctx.appId,
		purpose: ctx.purpose
	}
};

// ---- the sender's bridge: begin and finish, on the real envelope functions ---------------------------------------------------
function senderRoutes(
	tamper: { rootSwap?: boolean; wrongCtx?: boolean; badSeal?: boolean } = {}
): Record<string, Route> {
	const states = new Map<string, v2.SealState>();
	const wire = (s: v2.KeySchedule) => ({
		encKey: b64u(s.encKey),
		noncePrefix: b64u(s.noncePrefix)
	});
	return {
		'/v2/seal/begin': (b, meta) => {
			const { state, pageKeys } = v2.beginSeal({
				ctx,
				signerRef: { kind: 1, account: senderAddr },
				privacy: 1
			});
			const id = hex(rnd(8));
			states.set(id, state);
			const sealed = meta.seal({
				body: wire(pageKeys.body),
				fileIndex: wire(pageKeys.fileIndex),
				thumbs: Object.fromEntries(Object.entries(pageKeys.thumbs).map(([i, s]) => [i, wire(s)]))
			});
			void b;
			return {
				result: {
					sealId: id,
					bodyCtx: b64u(tamper.wrongCtx ? rnd(32) : pageKeys.bodyCtx),
					salt: b64u(pageKeys.salt),
					sealed: tamper.badSeal ? sealed.slice(0, -4) + 'AAAA' : sealed
				}
			};
		},
		'/v2/seal/finish': async (b, meta) => {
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
				const card = v2.decodeCardV2(bytes);
				return {
					address: card.account,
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
						root: tamper.rootSwap ? rnd(32) : unb64u(body.root, 32),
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
					...(rb && 'chunks' in rb
						? { rosterBlob: { chunks: rb.chunks.map((c) => b64u(c)) } }
						: {}),
					sealed: meta.seal({
						roomTagKeys: Object.fromEntries(
							[...done.secrets.roomTagKeys].map(([a, k]) => [a, b64u(k)])
						),
						linkFetchTokens: done.secrets.linkFetchTokens.map((t) => b64u(t))
					})
				}
			};
		}
	};
}

// ---- the member's bridge: unwrap -------------------------------------------------------------------------------------------
function memberRoutes(over: { wrongCommit?: boolean } = {}): Record<string, Route> {
	return {
		'/v2/open/unwrap': async (b, meta) => {
			const envelope = unb64u(b.envelope);
			const u = await v2.unwrapForPage({
				envelopeBytes: envelope,
				docId: v2.fromHex(b.docId as string),
				...verifyDeps,
				address: memberAddr,
				generations: [member.keys]
			});
			const w = (s: v2.KeySchedule) => ({
				encKey: b64u(s.encKey),
				noncePrefix: b64u(s.noncePrefix)
			});
			const secret = {
				body: w(u.keys.body),
				...(u.keys.fileIndex ? { fileIndex: w(u.keys.fileIndex) } : {}),
				thumbs: Object.fromEntries(Object.entries(u.keys.thumbs).map(([i, s]) => [i, w(s)])),
				...(u.keys.roster ? { roster: w(u.keys.roster) } : {}),
				...(u.keys.memberFetchToken ? { memberFetchToken: b64u(u.keys.memberFetchToken) } : {})
			};
			return {
				result: {
					sealed: meta.seal(secret),
					bodyCtx: b64u(u.bodyCtx),
					bodyCommit: b64u(over.wrongCommit ? rnd(32) : u.bodyCommit),
					verified: {
						epoch: '0',
						isCurrent: true,
						passed: u.report.checks.filter((c) => c.status === 'pass').length,
						notChecked: [],
						notes: []
					}
				}
			};
		}
	};
}

const pair = async (routes: Record<string, Route>, address: string) => {
	const d = bridgeDouble({ address, routes });
	const c = new BridgeClient({ base: 'http://127.0.0.1:7777', origin: d.origin, fetch: d.f });
	await c.pair(CODE);
	return c;
};

const streamOf = (b: Uint8Array): v2.StreamFile['stream'] =>
	async function* () {
		for (let o = 0; o < b.length; o += 300_000)
			yield b.subarray(o, Math.min(b.length, o + 300_000));
	};
const data = [big(1_100_000), new TextEncoder().encode('hello')];

async function send(tamper: Parameters<typeof senderRoutes>[0] = {}) {
	const c = await pair(senderRoutes(tamper), senderAddr);
	const begun = await sealBegin(c, { room, privacy: 1 });
	const chunks: Uint8Array[] = [];
	const r = await v2.sealBundleWithKeys({
		keys: begun.pageKeys.body,
		bodyCtx: begun.pageKeys.bodyCtx,
		bundle: {
			title: 't',
			message: 'm',
			files: data.map((b, i) => ({
				name: ['a.bin', 'n.txt'][i] as string,
				mime: 'x/y',
				mtime: 1n,
				size: BigInt(b.length),
				stream: streamOf(b)
			}))
		},
		onBodyChunk: (ct) => void chunks.push(ct.slice())
	});
	const idx = await v2.sealFileIndexWithKeys({
		keys: begun.pageKeys.fileIndex,
		bodyCtx: begun.pageKeys.bodyCtx,
		prefix: r.prefix
	});
	const th = await v2.sealThumbWithKeys({
		keys: begun.pageKeys.thumbs[0] as v2.KeySchedule,
		bodyCtx: begun.pageKeys.bodyCtx,
		thumb: { format: 1, width: 8, height: 8, bytes: rnd(60) }
	});
	const finish = () =>
		sealFinish(c, {
			sealId: begun.sealId,
			begun,
			body: r.body,
			fileCount: r.fileCount,
			fileIndex: { sizePadded: idx.sizePadded, root: idx.root },
			thumbs: [{ index: 0, sizePadded: th.sizePadded, root: th.root }],
			recipients: [{ card: memberCard }]
		});
	return { c, begun, chunks, idx, th, finish };
}

describe('sending to a person and opening it, through the bridge, with keys only', () => {
	it('the page seals, the signer finishes, the chain records it, the member opens it with keys from their signer', async () => {
		const s = await send();
		const done = await s.finish();
		expect(done.epoch).toBe(0n);
		expect(done.secrets.linkFetchTokens).toEqual([]);
		expect(Object.keys(done.secrets.roomTagKeys)).toEqual([memberAddr]);
		chain.anchor(sender.a20, {
			roomId: room,
			docId: done.docId,
			epoch: 0n,
			manifestHash: done.manifestHash,
			prevManifestHash: new Uint8Array(32),
			formatVersion: 2
		});

		const mc = await pair(memberRoutes(), memberAddr);
		const un = await unwrapDocument(mc, { docId: done.docId, envelope: done.envelope });
		expect(un.verified.passed).toBeGreaterThan(5);
		expect(un.keys.fileIndex && un.keys.roster && Object.keys(un.keys.thumbs)).toBeTruthy();
		// the member's token for the storage service arrives with the keys: 32 bytes, and not one of the schedules
		expect(un.keys.memberFetchToken?.length).toBe(32);
		expect(hex(un.keys.memberFetchToken as Uint8Array)).not.toBe(hex(un.keys.body.encKey));

		// the page opens everything with the schedules, never the document key
		const got: Uint8Array[][] = [];
		const sink: v2.BodySink = {
			onHeader: (h) => void h.files.forEach(() => got.push([])),
			onData: (i, p) => void (got[i] as Uint8Array[]).push(p.slice())
		};
		const opened = await v2.openBodyStreamingWithKeys({
			keys: un.keys.body,
			bodyCtx: un.bodyCtx,
			manifest: done.manifest,
			bodyChunks: s.chunks,
			sink
		});
		expect(opened.header.files.map((f) => f.name)).toEqual(['a.bin', 'n.txt']);
		for (let i = 0; i < data.length; i++) {
			const all = new Uint8Array((got[i] as Uint8Array[]).reduce((n, p) => n + p.length, 0));
			let o = 0;
			for (const p of got[i] as Uint8Array[]) (all.set(p, o), (o += p.length));
			expect(hex(all)).toBe(hex(data[i] as Uint8Array));
		}
		const list = await v2.openFileListWithKeys({
			manifest: done.manifest,
			bodyCtx: un.bodyCtx,
			fileIndexKeys: un.keys.fileIndex as v2.KeySchedule,
			fileIndexChunks: s.idx.chunks,
			bodyKeys: un.keys.body,
			leadingBodyChunks: s.chunks.slice(0, 1)
		});
		expect(list.checkedAgainstFile).toBe(true);
		const t = await v2.openThumbnailsWithKeys({
			manifest: done.manifest,
			bodyCtx: un.bodyCtx,
			thumbKeys: un.keys.thumbs,
			fileCount: 2,
			chunksFor: async () => s.th.chunks
		});
		expect([...t.thumbs.keys()]).toEqual([0]);
		const roster = await v2.openRosterWithKeys({
			keys: un.keys.roster as v2.KeySchedule,
			chunks: (done.rosterBlob as { chunks: Uint8Array[] }).chunks,
			bodyCtx: un.bodyCtx,
			chunkCount: 1,
			chunkRoot: done.manifest.roster.root,
			expectedRosterRoot: done.manifest.rosterRoot
		});
		expect(roster.length).toBe(1);
	});

	it('a signer that returns a document with another body root is caught by the page', async () => {
		const s = await send({ rootSwap: true });
		await expect(s.finish()).rejects.toBeInstanceOf(NotYourBridge);
	});

	it('a begin answer with a body context other than the one the manifest then carries is caught at finish', async () => {
		const s = await send({ wrongCtx: true });
		await expect(s.finish()).rejects.toBeInstanceOf(NotYourBridge);
	});

	it('a sealed answer that does not open is refused, not guessed at', async () => {
		const c = await pair(senderRoutes({ badSeal: true }), senderAddr);
		await expect(sealBegin(c, { room, privacy: 1 })).rejects.toBeInstanceOf(NotYourBridge);
	});

	it('an unwrap that names another commitment than the envelope carries is refused', async () => {
		const s = await send();
		const done = await s.finish();
		chain.anchor(sender.a20, {
			roomId: room,
			docId: done.docId,
			epoch: 0n,
			manifestHash: done.manifestHash,
			prevManifestHash: new Uint8Array(32),
			formatVersion: 2
		});
		const mc = await pair(memberRoutes({ wrongCommit: true }), memberAddr);
		await expect(
			unwrapDocument(mc, { docId: done.docId, envelope: done.envelope })
		).rejects.toBeInstanceOf(NotYourBridge);
	});
});
