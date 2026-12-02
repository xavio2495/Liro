import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PROFILES } from '@liro/envelope';
import { keccak256 } from 'viem';
import { describe, expect, it } from 'vitest';
import { VaultChainError, vaultChain } from '../src/lib/chain/live.ts';

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, p), 'utf8');

describe('the vault reads the chain with the page’s own readers', () => {
	it('viem.ts, views.ts and rest.ts are the page’s, byte for byte', () => {
		expect(read('../src/lib/chain/viem.ts')).toBe(read('../../web/src/lib/chain/viem.ts'));
		expect(read('../src/lib/chain/views.ts')).toBe(read('../../web/src/lib/chain/views.ts'));
		expect(read('../src/lib/chain/rest.ts')).toBe(read('../../web/src/lib/room/rest.ts'));
	});
});

describe('the vault’s chain context', () => {
	const CODE = '0x6001600055';
	const dep = PROFILES.diana.deployments.v2;
	if (!dep) throw new Error('no v2');
	const profileWith = (hashes: string[]) => ({
		...PROFILES.diana,
		deployments: {
			...PROFILES.diana.deployments,
			v2: { ...dep, rooms: { ...dep.rooms, codeHashes: hashes } }
		}
	});
	const client = (over: { chainId?: number; code?: string } = {}) =>
		({
			getChainId: async () => over.chainId ?? 9800,
			getCode: async () => over.code ?? CODE
		}) as never;

	it('is none while the network has no deployment', () => {
		expect(
			vaultChain({ profile: { ...PROFILES.diana, deployments: { v1: null, v2: null } } })
		).toBeNull();
	});

	it('is believed only on the right chain with the pinned code', async () => {
		const ok = vaultChain({ profile: profileWith([keccak256(CODE)]), client: client() });
		const ctx = await ok?.verifyContext();
		expect(ctx?.expected.evmChainId).toBe(9800);
		expect(ctx?.contract.pinnedCodeHashes).toEqual([keccak256(CODE)]);
		const wrongChain = vaultChain({
			profile: profileWith([keccak256(CODE)]),
			client: client({ chainId: 1 })
		});
		await expect(wrongChain?.verifyContext()).rejects.toMatchObject({ code: 'WRONG_CHAIN' });
		const wrongCode = vaultChain({
			profile: profileWith([`0x${'11'.repeat(32)}`]),
			client: client()
		});
		await expect(wrongCode?.verifyContext()).rejects.toBeInstanceOf(VaultChainError);
		const noCode = vaultChain({
			profile: profileWith([keccak256(CODE)]),
			client: client({ code: '0x' })
		});
		await expect(noCode?.verifyContext()).rejects.toMatchObject({ code: 'WRONG_CODE' });
	});

	it('does not cache a failed check', async () => {
		let chainId = 1;
		const c = { getChainId: async () => chainId, getCode: async () => CODE } as never;
		const v = vaultChain({ profile: profileWith([keccak256(CODE)]), client: c });
		await expect(v?.verifyContext()).rejects.toBeDefined();
		chainId = 9800;
		await expect(v?.verifyContext()).resolves.toBeDefined();
	});
});
