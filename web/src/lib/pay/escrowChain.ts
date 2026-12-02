// The escrow for this build's network, read-only. There is none until one is deployed and reviewed: the network profile then
// has no escrow address and this returns null, which the pages show as "payments are not available". The contract is
// believed only if the RPC reports the profile's chain and the code at its address hashes to a value the profile pins.
import { type NetworkProfile, profileFromEnv, viemHttpOptions } from '@liro/envelope';
import { createPublicClient, http, keccak256, type PublicClient } from 'viem';
import {
	type EscrowLogs,
	type EscrowViews,
	type Hex,
	viemEscrowLogs,
	viemEscrowViews
} from './escrowViews.ts';

export class EscrowChainError extends Error {
	constructor(
		readonly code: 'WRONG_CHAIN' | 'WRONG_CODE' | 'NO_PIN',
		message: string
	) {
		super(message);
		this.name = 'EscrowChainError';
	}
}

export interface LiveEscrow {
	address: Hex;
	views: EscrowViews;
	logs: EscrowLogs;
	/** Refuses an RPC that is not the profile's chain and an address whose code is not a pinned one. Retried after a failure. */
	verifyIdentity(): Promise<void>;
}

export interface LiveEscrowOptions {
	profile?: NetworkProfile;
	client?: PublicClient;
}

const env = import.meta.env as Record<string, string | undefined>;

export function liveEscrow(o: LiveEscrowOptions = {}): LiveEscrow | null {
	const profile =
		o.profile ??
		profileFromEnv({
			LIRO_NETWORK: env.VITE_LIRO_NETWORK,
			LIRO_I_UNDERSTAND_MAINNET: env.VITE_LIRO_I_UNDERSTAND_MAINNET
		});
	const dep = profile.deployments.v2;
	const escrow = dep?.escrow;
	if (!dep || !escrow) return null;
	const evmRpc = env.VITE_EVM_RPC ?? profile.endpoints.evmRpc;
	const client =
		o.client ?? createPublicClient({ ccipRead: false, transport: http(evmRpc, viemHttpOptions()) });
	const address = escrow.address as Hex;
	const pinned = escrow.codeHashes.map((h) => h.toLowerCase());

	let identity: Promise<void> | undefined;
	const verifyIdentity = () => {
		if (!identity) {
			const mine = (async () => {
				if (pinned.length === 0)
					throw new EscrowChainError('NO_PIN', 'no reviewed code hash is pinned for the escrow');
				const id = await client.getChainId();
				if (id !== profile.evmChainId)
					throw new EscrowChainError(
						'WRONG_CHAIN',
						`the RPC reports chain ${id}, not ${profile.id} (${profile.evmChainId})`
					);
				const code = await client.getCode({ address });
				if (!code || code === '0x' || !pinned.includes(keccak256(code).toLowerCase()))
					throw new EscrowChainError(
						'WRONG_CODE',
						'the code at the escrow address is not the reviewed one'
					);
			})();
			mine.catch(() => {
				if (identity === mine) identity = undefined;
			});
			identity = mine;
		}
		return identity;
	};

	return {
		address,
		views: viemEscrowViews(client, address),
		logs: viemEscrowLogs(client, address, BigInt(dep.deployBlock)),
		verifyIdentity
	};
}
