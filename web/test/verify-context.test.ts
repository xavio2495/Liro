import { v2 } from '@liro/envelope';
import { mldsa87 } from '@qorechain/pqc';
import { describe, expect, it } from 'vitest';
import { getVerifyContext, getVerifyContextFor } from '../src/lib/services.ts';
import type { VerifyContextV2 } from '../src/lib/verify/v2page.ts';

const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));

async function envelopeFor(contract: Uint8Array): Promise<Uint8Array> {
	const keys = mldsa87.keygen();
	const d = await v2.sealDocumentV2({
		ctx: {
			chainId: 'qorechain-diana',
			evmChainId: 9800,
			contract,
			roomId: rnd(32),
			appId: 'liro',
			purpose: 'dataroom/doc'
		},
		signer: { ref: { kind: 3, publicKey: keys.publicKey }, secretKey: keys.secretKey },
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
	return d.envelopeBytes;
}

const marker = { expected: { chainId: 'live' } } as unknown as VerifyContextV2;
const live = () => ({ verifyContext: async () => marker }) as never;

describe('which chain a dropped version-2 file is checked against', () => {
	it('a file made by this tab’s demo is checked against the demo, and said to be', async () => {
		const demo = getVerifyContext();
		const r = await getVerifyContextFor(await envelopeFor(demo.contract.address), { live });
		expect(r.demo).toBe(true);
		expect(r.ctx.contract.address).toEqual(demo.contract.address);
	});
	it('every other file is checked against the live chain, never the demo', async () => {
		const r = await getVerifyContextFor(await envelopeFor(rnd(20)), { live });
		expect(r.demo).toBe(false);
		expect(r.ctx).toBe(marker);
	});
	it('a live chain that fails its checks is an error, never a quiet fall back to the demo', async () => {
		const broken = () =>
			({
				verifyContext: async () => {
					throw new Error('the code at the room address is not the reviewed LiroRooms');
				}
			}) as never;
		await expect(getVerifyContextFor(await envelopeFor(rnd(20)), { live: broken })).rejects.toThrow(
			/not the reviewed/
		);
	});
	it('a build with no deployment says it is the demo world', async () => {
		const r = await getVerifyContextFor(await envelopeFor(rnd(20)), { live: () => null });
		expect(r.demo).toBe(true);
	});
});
