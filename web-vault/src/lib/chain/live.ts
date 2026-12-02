// The vault's OWN chain reads (SPEC-VAULT §5): it verifies a document against the chain itself and never takes the page's word.
// viem.ts, views.ts and rest.ts are the page's own readers, byte for byte (test/mirror.test.ts keeps them identical); this file
// is the page's `liveChain` trimmed to what verification needs. The contract is believed only if the RPC reports the profile's
// chain id and the code at its address hashes to a value the profile pins.
import {
	evmToQorAddress,
	LIRO,
	type NetworkProfile,
	profileFromEnv,
	qorToEvmAddress,
	type v2,
	viemHttpOptions
} from '@liro/envelope';
import {
	bytesToHex,
	createPublicClient,
	hexToBytes,
	http,
	keccak256,
	type PublicClient
} from 'viem';
import type { ChainCtx } from '../open.ts';
import { restKeyReader } from './rest.ts';
import { viemAccountViews, viemRoomsViews } from './viem.ts';
import { readerFromViews } from './views.ts';

type Hex = `0x${string}`;

export class VaultChainError extends Error {
	constructor(
		readonly code: 'NO_DEPLOYMENT' | 'WRONG_CHAIN' | 'WRONG_CODE',
		message: string
	) {
		super(message);
		this.name = 'VaultChainError';
	}
}

export interface VaultChainOptions {
	profile?: NetworkProfile;
	client?: PublicClient;
	fetch?: typeof fetch;
}

const env = import.meta.env as Record<string, string | undefined>;

/** The chain context for this build's network, or null while the profile has no V2 deployment (the vault then cannot open anything). */
export function vaultChain(
	o: VaultChainOptions = {}
): { verifyContext(): Promise<ChainCtx> } | null {
	const profile =
		o.profile ??
		profileFromEnv({
			LIRO_NETWORK: env.VITE_LIRO_NETWORK,
			LIRO_I_UNDERSTAND_MAINNET: env.VITE_LIRO_I_UNDERSTAND_MAINNET
		});
	const dep = profile.deployments.v2;
	if (!dep) return null;
	const evmRpc = env.VITE_EVM_RPC ?? profile.endpoints.evmRpc;
	const rest = env.VITE_REST ?? profile.endpoints.rest;
	const client =
		o.client ?? createPublicClient({ ccipRead: false, transport: http(evmRpc, viemHttpOptions()) });
	const rooms = dep.rooms.address as Hex;
	const keyStatus = dep.keyStatus.address as Hex;
	const pinned = dep.rooms.codeHashes.map((h) => h.toLowerCase());
	const views = viemRoomsViews(client, rooms);
	const account = viemAccountViews(client, {
		keyStatus,
		...(rest ? { rest } : {}),
		...(o.fetch ? { fetch: o.fetch } : {}),
		bech32: (a20) => evmToQorAddress(bytesToHex(a20))
	});
	const keyReader = restKeyReader(rest ?? '', o.fetch);

	let identity: Promise<{ codeHash: Hex }> | undefined;
	const verifyIdentity = () => {
		if (!identity) {
			const mine = (async () => {
				const id = await client.getChainId();
				if (id !== profile.evmChainId)
					throw new VaultChainError(
						'WRONG_CHAIN',
						`the RPC reports chain ${id}, not ${profile.id} (${profile.evmChainId})`
					);
				const code = await client.getCode({ address: rooms });
				if (!code || code === '0x')
					throw new VaultChainError('WRONG_CODE', 'there is no contract at the room address');
				const codeHash = keccak256(code);
				if (!pinned.includes(codeHash.toLowerCase()))
					throw new VaultChainError(
						'WRONG_CODE',
						'the code at the room address is not the reviewed LiroRooms'
					);
				return { codeHash };
			})();
			mine.catch(() => {
				// a failed check is retried next time, never cached
				if (identity === mine) identity = undefined;
			});
			identity = mine;
		}
		return identity;
	};

	const keys: v2.SignerKeysV2 = {
		resolve: async (ref) => {
			if (ref.kind === 3) return ref.publicKey;
			// a device's key comes from its card in the document's trailer, which the verifier judges itself
			if (ref.kind === 2) return null;
			return (await keyReader.get(ref.account)).mldsa ?? null;
		},
		account20: (address) => hexToBytes(qorToEvmAddress(address) as Hex)
	};

	return {
		async verifyContext() {
			const { codeHash } = await verifyIdentity();
			return {
				reader: readerFromViews(views, account),
				keys,
				expected: {
					chainId: profile.chainId,
					evmChainId: profile.evmChainId,
					appId: LIRO.appId,
					purpose: LIRO.purpose
				},
				contract: { address: hexToBytes(rooms), codeHash, pinnedCodeHashes: pinned }
			};
		}
	};
}
