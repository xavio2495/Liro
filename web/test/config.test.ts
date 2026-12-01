import { PROFILES } from '@liro/envelope';
import { describe, expect, it } from 'vitest';
import { CONFIG, NETWORK } from '../src/lib/room/config.ts';

describe('the site reads its network from the shared profile', () => {
	it('defaults to diana, with the profile gateways, chain ids and pinned deployment', () => {
		const p = PROFILES.diana;
		expect(NETWORK).toBe('diana');
		expect(CONFIG.chainId).toBe(p.chainId);
		expect(CONFIG.evmChainId).toBe(p.evmChainId);
		expect(CONFIG.evmRpc).toBe(p.endpoints.evmRpc);
		expect(CONFIG.rest).toBe(p.endpoints.rest);
		expect(CONFIG.contract).toBe(p.deployments.v1?.contract);
		expect(CONFIG.codeHash).toBe(p.deployments.v1?.codeHash);
		expect(CONFIG.startBlock).toBe(BigInt(p.deployments.v1?.startBlock ?? -1));
	});
	it('the gateways are https and are not the mainnet ones', () => {
		for (const u of [CONFIG.evmRpc, CONFIG.rest]) {
			expect(u.startsWith('https://')).toBe(true);
			expect(u).toContain('-testnet.');
		}
	});
});
