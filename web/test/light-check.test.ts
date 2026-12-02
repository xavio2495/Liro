import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LIRO, PROFILES, qorToEvmAddress, v2 } from '@liro/envelope';
import { ChainTrustError, ProofError } from '@liro/lightproof';
import { mldsa87 } from '@qorechain/pqc';
import { addressFromBytes } from '@qorechain/qoresign';
import { describe, expect, it } from 'vitest';
import { fakeLightClient, SlotTable } from '../../packages/signer/test/helpers/light-fake.ts';
import { checkHeaders, type WorkerLike } from '../src/lib/light/client.ts';
import { LIGHT_COPY, LightCheckFailed, runWithHeaders } from '../src/lib/light/run.ts';
import type { V2Drop } from '../src/lib/verify/v2page.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const bytes = (h: string) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const profile = PROFILES.diana;
const dep = profile.deployments.v2 as NonNullable<typeof profile.deployments.v2>;
const ROOMS = dep.rooms.address;
const CODE = bytes(dep.rooms.codeHashes[0] as string);

async function world() {
	const uploader = { a20: rnd(20), kp: mldsa87.keygen() };
	const account = addressFromBytes(uploader.a20).bech32;
	const roomId = rnd(32);
	const d = await v2.sealDocumentV2({
		ctx: {
			chainId: profile.chainId,
			evmChainId: profile.evmChainId,
			contract: bytes(ROOMS),
			roomId,
			appId: LIRO.appId,
			purpose: LIRO.purpose
		},
		signer: { ref: { kind: 1, account }, secretKey: uploader.kp.secretKey },
		privacy: 1,
		recipients: [],
		links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
		bodyUris: [],
		fileIndex: true,
		bundle: {
			title: 't',
			message: '',
			files: [{ name: 'a', mime: 'x/y', mtime: 1n, data: rnd(10) }]
		}
	});
	const docId = v2.docIdEpoch0(roomId, d.manifestHash);
	const drop: V2Drop = { name: 'a.envelope', envelope: d.envelopeBytes };
	const a = qorToEvmAddress(account).toLowerCase();
	const client = (o: { manifestHash?: Uint8Array; failWith?: Error; keyFails?: Error } = {}) => {
		const r = `0x${hex(roomId)}`;
		const table = new SlotTable()
			.room(r, { admin: 0x11n })
			.document(r, `0x${hex(docId)}`, {
				epoch: 0n,
				manifestHash: `0x${hex(o.manifestHash ?? d.manifestHash)}`,
				anchoredAt: 1_800_000_000n,
				anchoredBlock: 450n
			})
			.role(r, a, { mask: 1n, grantedAt: 1n });
		const fake = fakeLightClient({
			table,
			codeHash: CODE,
			blockTime: '2026-12-02T10:00:00Z',
			accounts: { [a]: { publicKey: uploader.kp.publicKey, registeredHeight: 5 } },
			...(o.failWith ? { failWith: o.failWith } : {})
		}) as unknown as { reader: Record<string, unknown> };
		if (o.keyFails)
			fake.reader.pqcAccount = async () => {
				throw o.keyFails;
			};
		return { ...fake, chain: {}, persist: async () => true, startedFrom: 'pinned' } as never;
	};
	return { drop, client };
}

describe('checking a file against block headers', () => {
	it('verifies over proven state and says what the headers back and what they do not', async () => {
		const w = await world();
		const r = await runWithHeaders(w.drop, { profile, open: async () => w.client() });
		expect(r.result.report.checks.filter((c) => c.status === 'fail')).toEqual([]);
		for (const id of ['contract', 'docid', 'record', 'signature', 'authorised', 'recordmatch'])
			expect(r.result.report.checks.find((c) => c.id === id)?.status, id).toBe('pass');
		expect(r.trust.level).toBe('verified-against-block-headers');
		expect(r.trust.summary).toMatch(/two thirds/);
		expect(r.trust.caveats.join(' ')).toMatch(/not post-quantum/);
		expect(r.trust.caveats.join(' ')).toMatch(/No independent witness/);
	});

	it('a record that does not match the signed file fails the checks', async () => {
		const w = await world();
		const r = await runWithHeaders(w.drop, {
			profile,
			open: async () => w.client({ manifestHash: rnd(32) })
		});
		expect(r.result.report.ok).toBe(false);
		expect(r.result.report.checks.some((c) => c.status === 'fail')).toBe(true);
	});

	it('a stale checkpoint, a bad proof and an unreachable node are failures with their own sentence, never a pass', async () => {
		const w = await world();
		for (const [err, code, text] of [
			[new ChainTrustError('EXPIRED', 'old'), 'EXPIRED', LIGHT_COPY.expired],
			[new ChainTrustError('FORK', 'two blocks'), 'FORK', LIGHT_COPY.trust('FORK')],
			[new ProofError('no'), 'PROOF', LIGHT_COPY.proof],
			[new TypeError('fetch failed'), 'UNREACHABLE', LIGHT_COPY.unreachable]
		] as const) {
			await expect(
				runWithHeaders(w.drop, { profile, open: async () => w.client({ failWith: err }) })
			).rejects.toMatchObject({ code, message: text });
		}
	});

	it('one read that fails to prove refuses the whole run, even where the verifier would only call it unchecked', async () => {
		const w = await world();
		await expect(
			runWithHeaders(w.drop, {
				profile,
				open: async () => w.client({ keyFails: new ProofError('the key proof is wrong') })
			})
		).rejects.toMatchObject({ code: 'PROOF' });
	});

	it('a network with no pinned checkpoint says so', async () => {
		const w = await world();
		await expect(
			runWithHeaders(w.drop, { profile: { ...profile, lightClient: null } as never })
		).rejects.toMatchObject({ code: 'NO_PIN', message: LIGHT_COPY.noPin });
	});
});

describe('the header check worker', () => {
	const drop: V2Drop = { name: 'x', envelope: new Uint8Array(1) };
	const fake = (reply?: unknown) => {
		const w = {
			ended: false,
			sent: [] as unknown[],
			onmessage: null as WorkerLike['onmessage'],
			onerror: null as WorkerLike['onerror'],
			postMessage(m: unknown) {
				this.sent.push(m);
				if (reply !== undefined) queueMicrotask(() => this.onmessage?.({ data: reply } as never));
			},
			terminate() {
				this.ended = true;
			}
		};
		return w;
	};

	it('hands back the answer or the failure and ends the worker every time', async () => {
		const ok = fake({ ok: true, outcome: { startedFrom: 'pinned' } });
		await expect(checkHeaders(drop, { worker: () => ok })).resolves.toEqual({
			startedFrom: 'pinned'
		});
		expect(ok.ended).toBe(true);
		const bad = fake({ ok: false, code: 'PROOF', message: LIGHT_COPY.proof });
		await expect(checkHeaders(drop, { worker: () => bad })).rejects.toMatchObject({
			code: 'PROOF'
		});
		expect(bad.ended).toBe(true);
		const silent = fake();
		await expect(
			checkHeaders(drop, { worker: () => silent, timeoutMs: 20 })
		).rejects.toBeInstanceOf(LightCheckFailed);
		expect(silent.ended).toBe(true);
	});
});

describe('the worker policy for hosts that read _headers', () => {
	it('lets the chain-checking workers reach the network’s gateways, and the PDF reader nothing', () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const text = readFileSync(join(here, '..', 'static', '_headers'), 'utf8');
		const block =
			/\/_app\/immutable\/workers\/\*\n\s+Content-Security-Policy: ([^\n]+)/.exec(text)?.[1] ?? '';
		for (const url of [profile.endpoints.rpc, profile.endpoints.evmRpc, profile.endpoints.rest])
			expect(block).toContain(new URL(url as string).origin);
		expect(/\/pdfjs\/\*\n\s+Content-Security-Policy: [^\n]*connect-src 'none'/.test(text)).toBe(
			true
		);
	});
});
