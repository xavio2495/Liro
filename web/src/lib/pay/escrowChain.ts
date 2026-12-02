// The escrow for this build's network, read-only. There is none until one is deployed and reviewed: the network profile then
// has no escrow address and this returns null, which the pages show as "payments are not available". The contract is
// believed only if the RPC reports the profile's chain and the code at its address hashes to a value the profile pins.
import { IMMUTABLE_RANGES } from '@liro/abi';
import { type NetworkProfile, profileFromEnv, viemHttpOptions } from '@liro/envelope';
import { createPublicClient, hexToBytes, http, keccak256, type PublicClient } from 'viem';
import {
	type EscrowLogs,
	type EscrowViews,
	type Hex,
	viemEscrowLogs,
	viemEscrowViews
} from './escrowViews.ts';

export class EscrowChainError extends Error {
	constructor(
		readonly code: 'WRONG_CHAIN' | 'WRONG_CODE' | 'NO_PIN' | 'NO_SETTINGS',
		message: string
	) {
		super(message);
		this.name = 'EscrowChainError';
	}
}

/**
 * keccak256 of the runtime code with the contract's immutable byte ranges zeroed: the hash the package pins. The three
 * immutables differ per deployment, so a hash of the raw code could never match a pin made before the contract was deployed.
 */
export function maskedCodeHash(code: Hex): Hex {
	// viem's hexToBytes, not Node's Buffer: a browser has none
	const bytes = hexToBytes(code);
	for (const [start, length] of IMMUTABLE_RANGES.LiroEscrow) bytes.fill(0, start, start + length);
	return keccak256(bytes);
}

export interface LiveEscrow {
	address: Hex;
	views: EscrowViews;
	logs: EscrowLogs;
	/** Refuses an RPC that is not the profile's chain and an address whose code is not a pinned one. Retried after a failure. */
	verifyIdentity(): Promise<void>;
	/** The latest block's time in seconds: deadlines are judged against the chain's clock, never the viewer's. */
	chainTime(): Promise<number>;
}

export interface LiveEscrowOptions {
	profile?: NetworkProfile;
	client?: PublicClient;
	/**
	 * The three values fixed at deployment that the code hash cannot cover. When given, they are read back from the contract and
	 * must match, or the contract is refused.
	 */
	expectImmutables?: { tokenAdmin?: Hex; tokenDelay?: bigint; nativeQuantum?: bigint };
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

	const views = viemEscrowViews(client, address);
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
				// the reviewed code with its three immutables masked out (their values are checked below), or exactly a
				// per-deployment hash the profile pins
				const exact = !!code && code !== '0x' && pinned.includes(keccak256(code).toLowerCase());
				const masked =
					!!code && code !== '0x' && pinned.includes(maskedCodeHash(code).toLowerCase());
				if (!exact && !masked)
					throw new EscrowChainError(
						'WRONG_CODE',
						'the code at the escrow address is not the reviewed one'
					);
				const want = o.expectImmutables;
				// an exact per-deployment hash already covers the three settings (they are part of the code); the masked pin does
				// not, so without the reviewed settings to compare it is not "the reviewed escrow": it fails closed
				if (
					!exact &&
					(!want ||
						want.tokenAdmin === undefined ||
						want.tokenDelay === undefined ||
						want.nativeQuantum === undefined)
				)
					throw new EscrowChainError(
						'NO_SETTINGS',
						'the reviewed deployment settings are not known, so this contract cannot be called the reviewed escrow'
					);
				if (want) {
					const got = await views.immutables();
					if (
						(want.tokenAdmin && want.tokenAdmin.toLowerCase() !== got.tokenAdmin) ||
						(want.tokenDelay !== undefined && want.tokenDelay !== got.tokenDelay) ||
						(want.nativeQuantum !== undefined && want.nativeQuantum !== got.nativeQuantum)
					)
						throw new EscrowChainError(
							'WRONG_CODE',
							'the escrow was deployed with other settings than the reviewed ones'
						);
				}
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
		views,
		logs: viemEscrowLogs(client, address, BigInt(dep.deployBlock)),
		verifyIdentity,
		async chainTime() {
			return Number((await client.getBlock({ blockTag: 'latest' })).timestamp);
		}
	};
}
