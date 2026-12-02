import { v2 } from '@liro/envelope';
import { mldsa87 } from '@qorechain/pqc';
import { describe, expect, it } from 'vitest';
import { FakeChain, FLAG } from '../src/lib/chain/fake.ts';
import { readerFromViews } from '../src/lib/chain/views.ts';
import {
	plainVerdictV2,
	readV2Drop,
	runV2,
	sniff,
	type VerifyContextV2
} from '../src/lib/verify/v2page.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const PIN = `0x${'6d'.repeat(32)}`;
const big = (n: number) => {
	const out = new Uint8Array(n);
	for (let o = 0; o < n; o += 65_536)
		crypto.getRandomValues(out.subarray(o, Math.min(n, o + 65_536)));
	return out;
};

async function world(anchor = true) {
	const chain = new FakeChain({ start: BigInt(Math.floor(Date.now() / 1000)) });
	const admin = rnd(20);
	const relayer = rnd(20);
	const roomId = chain.createRoom(admin, rnd(32), {
		admin,
		flags: FLAG.anonDrop,
		relayers: [relayer]
	});
	const ctx = {
		chainId: 'qorechain-diana',
		evmChainId: 9800,
		contract: rnd(20),
		roomId,
		appId: 'liro',
		purpose: 'dataroom/doc'
	};
	const keys = mldsa87.keygen();
	const sealed = await v2.sealDocumentV2({
		ctx,
		signer: { ref: { kind: 3, publicKey: keys.publicKey }, secretKey: keys.secretKey },
		privacy: 1,
		recipients: [],
		links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
		bodyUris: [],
		fileIndex: true,
		bundle: {
			title: 't',
			message: '',
			files: [{ name: 'a.bin', mime: 'x/y', mtime: 1n, data: big(1_300_000) }]
		}
	});
	if (anchor)
		chain.anchor(relayer, {
			roomId,
			docId: sealed.docId,
			epoch: 0n,
			manifestHash: sealed.manifestHash,
			prevManifestHash: new Uint8Array(32),
			formatVersion: 2
		});
	const body = new Uint8Array(sealed.bodyChunks.reduce((n, c) => n + c.length, 0));
	let o = 0;
	for (const c of sealed.bodyChunks) {
		body.set(c, o);
		o += c.length;
	}
	const vctx: VerifyContextV2 = {
		reader: readerFromViews(chain, chain),
		keys: { resolve: async () => null, account20: () => new Uint8Array(20) },
		expected: {
			chainId: ctx.chainId,
			evmChainId: ctx.evmChainId,
			appId: ctx.appId,
			purpose: ctx.purpose
		},
		contract: { address: ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] }
	};
	return { sealed, body, vctx, ctx, roomId };
}
const file = (name: string, b: Uint8Array) => new File([b as BlobPart], name);
const hint = (w: Awaited<ReturnType<typeof world>>, docId = w.sealed.docId) =>
	v2.encodeHint({ network: 'qorechain-diana', contract: w.ctx.contract, roomId: w.roomId, docId });

describe('the Verify page, version-2 files', () => {
	it('tells a container, a version-2 envelope and anything else apart by their first bytes', async () => {
		const w = await world();
		expect(await sniff(file('a.liro', v2.encodePack({ envelope: w.sealed.envelopeBytes })))).toBe(
			'pack'
		);
		expect(await sniff(file('a.envelope', w.sealed.envelopeBytes))).toBe('envelope');
		expect(await sniff(file('old.envelope', rnd(200)))).toBe('other');
		expect(await sniff(file('empty', new Uint8Array(0)))).toBe('other');
	});

	it('a .liro file with its body is Authentic, and says the encrypted file matches', async () => {
		const w = await world();
		const pack = file(
			'doc.liro',
			v2.encodePack({ hint: hint(w), envelope: w.sealed.envelopeBytes, body: w.body })
		);
		const d = await readV2Drop(pack, 'pack');
		expect(d.bodyDigest?.chunkCount).toBe(w.sealed.manifest.body.chunkCount);
		const r = await runV2(d, w.vctx);
		expect(r.report.ok).toBe(true);
		expect(r.report.checks.find((c) => c.id === 'body')?.status).toBe('pass');
		const v = plainVerdictV2(r);
		expect(v.cls).toBe('pass');
		expect(v.headline).toBe('Authentic');
		expect(v.lines.join(' ')).toMatch(/one-time sender key/);
		expect(v.lines.join(' ')).toMatch(/exactly the one that was signed/);
	});

	it('a bare envelope works without a hint, and says the body was not compared', async () => {
		const w = await world();
		const d = await readV2Drop(file('doc.envelope', w.sealed.envelopeBytes), 'envelope');
		const r = await runV2(d, w.vctx);
		expect(r.report.ok).toBe(true);
		expect(plainVerdictV2(r).lines.join(' ')).toMatch(/did not add the encrypted file/);
	});

	it('a changed byte in the body is Not verified', async () => {
		const w = await world();
		const bad = w.body.slice();
		bad[1000] ^= 1;
		const d = await readV2Drop(
			file('x.liro', v2.encodePack({ envelope: w.sealed.envelopeBytes, body: bad })),
			'pack'
		);
		const r = await runV2(d, w.vctx);
		expect(r.report.ok).toBe(false);
		expect(plainVerdictV2(r)).toMatchObject({ cls: 'fail', headline: 'Not verified' });
	});

	it('a document the chain never recorded is not Authentic', async () => {
		const w = await world(false);
		const d = await readV2Drop(file('x.envelope', w.sealed.envelopeBytes), 'envelope');
		const v = plainVerdictV2(await runV2(d, w.vctx));
		expect(v.headline).not.toBe('Authentic');
	});

	it('a wrong docId in the hint cannot make a document pass', async () => {
		const w = await world();
		const d = await readV2Drop(
			file('x.liro', v2.encodePack({ hint: hint(w, rnd(32)), envelope: w.sealed.envelopeBytes })),
			'pack'
		);
		const r = await runV2(d, w.vctx);
		expect(r.report.ok).toBe(false);
	});

	it('a broken container is refused with a typed error, not a verdict', async () => {
		const w = await world();
		const good = v2.encodePack({ envelope: w.sealed.envelopeBytes, body: w.body });
		await expect(
			readV2Drop(file('x.liro', good.subarray(0, good.length - 5)), 'pack')
		).rejects.toMatchObject({
			code: 'MALFORMED'
		});
	});
});
