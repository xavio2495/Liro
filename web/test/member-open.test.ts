import { v2 } from '@liro/envelope';
import type { GatewayClient } from '@liro/gateway-client';
import { describe, expect, it } from 'vitest';
import { b64u } from '../src/lib/bridge/crypto.ts';
import { BridgeClient } from '../src/lib/bridge/client.ts';
import { readerFromViews } from '../src/lib/chain/views.ts';
import { DownloadFlow, verdictOf } from '../src/lib/download/model.ts';
import {
	MemberLeafMissing,
	MemberNeedsSigner,
	realDocSource
} from '../src/lib/download/realSource.ts';
import { bridgeDouble, CODE, type Route } from './support/bridgeDouble.ts';
import { hex, run } from './support/signerWorld.ts';

const PIN = `0x${'6d'.repeat(32)}`;
const BODY = 'for the people';

// What was sent to people (see people-send), opened by one of them: a second signer that holds the member's key unwraps the document,
// the page fetches the body from a storage service that applies the member rules, decrypts it and checks it.
async function memberWorld(
	o: {
		omitLeaf?: boolean;
		noToken?: boolean;
		wrongLeaf?: boolean;
		noBridge?: boolean;
		/** the member opens with their passkey vault instead of the signer */
		vault?: boolean;
	} = {}
) {
	const sent = await run();
	const { w, gateway } = sent;
	const docId = /^\/d\/([0-9a-f]{64})$/.exec(
		(sent.flow.state.result as { path: string }).path
	)?.[1] as string;
	const envelope = await gateway.docBytes(docId, 'envelope');
	const verifyDeps = {
		reader: readerFromViews(w.chain, w.chain),
		keys: {
			resolve: async (r: v2.ManifestV2['signer']) =>
				r.kind === 1 && r.account === w.senderAddr ? w.sender.kp.publicKey : null,
			account20: (a: string) => (a === w.senderAddr ? w.sender.a20 : w.member.a20)
		},
		contract: { address: w.ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
		expected: {
			chainId: w.ctx.chainId,
			evmChainId: w.ctx.evmChainId,
			appId: w.ctx.appId,
			purpose: w.ctx.purpose
		}
	};
	const wire = (s: v2.KeySchedule) => ({
		encKey: b64u(s.encKey),
		noncePrefix: b64u(s.noncePrefix)
	});
	const unwraps: string[] = [];
	const vaultAsked: string[] = [];
	const routes: Record<string, Route> = {
		'/v2/open/unwrap': async (b, meta) => {
			unwraps.push(b.docId as string);
			const u = await v2.unwrapForPage({
				envelopeBytes: await gateway.docBytes(b.docId as string, 'envelope'),
				docId: v2.fromHex(b.docId as string),
				...verifyDeps,
				address: w.member.address,
				generations: [w.member.keys]
			});
			const secret = {
				body: wire(u.keys.body),
				...(u.keys.fileIndex ? { fileIndex: wire(u.keys.fileIndex) } : {}),
				thumbs: Object.fromEntries(Object.entries(u.keys.thumbs).map(([i, s]) => [i, wire(s)])),
				...(u.keys.roster ? { roster: wire(u.keys.roster) } : {}),
				...(!o.noToken && u.keys.memberFetchToken
					? { memberFetchToken: b64u(u.keys.memberFetchToken) }
					: {})
			};
			return {
				result: {
					sealed: meta.seal(secret),
					bodyCtx: b64u(u.bodyCtx),
					bodyCommit: b64u(u.bodyCommit),
					...(o.omitLeaf
						? {}
						: {
								memberLeaf: o.wrongLeaf
									? hex(crypto.getRandomValues(new Uint8Array(32)))
									: hex(u.memberLeaf)
							}),
					verified: { epoch: '0', isCurrent: true, passed: 8, notChecked: [], notes: [] }
				}
			};
		}
	};
	const d = bridgeDouble({ address: w.member.address, routes });
	const bob = new BridgeClient({ base: 'http://127.0.0.1:7777', origin: d.origin, fetch: d.f });
	await bob.pair(CODE);
	// the storage service of the member rules: the token must be the registered one and the leaf must be one of the manifest's
	const manifest = v2.decodeManifest(v2.decodeEnvelopeV2(envelope).manifestBytes);
	const mints: Array<{ kind: string; proof: unknown }> = [];
	const gated: GatewayClient = {
		...gateway,
		mintToken: async (blobId, req) => {
			mints.push({ kind: req.kind, proof: req.proof });
			const leaf = (req.proof as { leaf?: string } | undefined)?.leaf;
			if (req.kind !== 'member' || !leaf || !manifest.leaves.some((l) => hex(l) === leaf))
				throw Object.assign(new Error('refused'), { status: 403, code: 'FORBIDDEN' });
			return gateway.mintToken(blobId, req);
		}
	};
	const source = realDocSource({
		gateway: gated,
		...verifyDeps,
		member: {
			bridge: () => (o.noBridge ? null : bob),
			...(o.vault
				? {
						vault: () => ({
							request: async <T>(req: { type: string } & Record<string, unknown>) => {
								vaultAsked.push(req.type);
								const u = await v2.unwrapForPage({
									envelopeBytes: req.envelope as Uint8Array,
									docId: v2.fromHex(req.docId as string),
									...verifyDeps,
									address: w.member.address,
									generations: [w.member.keys]
								});
								return {
									keys: u.keys,
									bodyCtx: u.bodyCtx,
									bodyCommit: u.bodyCommit,
									memberLeaf: u.memberLeaf,
									verified: { epoch: '0', isCurrent: true, passed: 8, notChecked: [], notes: [] }
								} as T;
							}
						})
					}
				: {})
		}
	});
	return { source, docId, unwraps, vaultAsked, mints, manifest, w };
}

describe('opening what was sent to people, as one of them, through their own signer', () => {
	it('verifies it, opens it through the signer, fetches the body with the member token and the leaf proof, and decrypts it', async () => {
		const m = await memberWorld();
		const f = new DownloadFlow(m.source, m.docId, '');
		await f.open();
		expect(f.state.phase).toBe('locked'); // it asks for the signer, not a password
		const view = f.state.view as NonNullable<typeof f.state.view>;
		expect(view).toMatchObject({ kind: 'ok', requiresSigner: true, requiresPassword: false });
		expect(verdictOf(view)).toBe('authentic');
		await f.unlockWithSigner();
		expect(f.state.phase).toBe('ready');
		expect(f.state.contents?.files).toEqual([{ name: 'contract.txt', size: BODY.length }]);
		await f.download();
		expect(f.state.phase).toBe('saved');
		expect(await f.state.files[0]?.blob.text()).toBe(BODY);
		expect(m.unwraps).toEqual([m.docId]);
		// every request to the storage service was a member request with a leaf the manifest lists
		expect(m.mints.length).toBeGreaterThan(0);
		for (const x of m.mints) {
			expect(x.kind).toBe('member');
			expect(m.manifest.leaves.some((l) => hex(l) === (x.proof as { leaf: string }).leaf)).toBe(
				true
			);
			expect((x.proof as { docId: string }).docId).toBe(m.docId);
		}
	});

	it('opens it with the passkey vault instead, never asking the signer, and fetches the same way', async () => {
		const m = await memberWorld({ vault: true, noBridge: true });
		const f = new DownloadFlow(m.source, m.docId, '');
		await f.open();
		await f.unlockWithSigner();
		expect(f.state.phase).toBe('ready');
		await f.download();
		expect(f.state.phase).toBe('saved');
		expect(await f.state.files[0]?.blob.text()).toBe(BODY);
		expect(m.vaultAsked).toEqual(['open']);
		expect(m.unwraps).toEqual([]);
		expect(m.mints.every((x) => x.kind === 'member')).toBe(true);
	});

	it('asks to connect the signer when none is paired, and says so in plain words', async () => {
		const m = await memberWorld({ noBridge: true });
		const f = new DownloadFlow(m.source, m.docId, '');
		await f.open();
		await f.unlockWithSigner();
		expect(f.state.phase).toBe('locked');
		expect(f.state.error).toBe(new MemberNeedsSigner().message);
	});

	it("refuses to go on when the signer does not say which leaf is the member's, or says one that is not in the document", async () => {
		for (const o of [{ omitLeaf: true }, { wrongLeaf: true }, { noToken: true }]) {
			const m = await memberWorld(o);
			const f = new DownloadFlow(m.source, m.docId, '');
			await f.open();
			await f.unlockWithSigner();
			expect(f.state.phase, JSON.stringify(o)).toBe('locked');
			expect(f.state.error, JSON.stringify(o)).toBeTruthy();
			expect(m.mints.length, JSON.stringify(o)).toBe(0); // nothing was asked of the storage service
		}
		expect(new MemberLeafMissing().message).toMatch(/place in the document/);
	});
});
