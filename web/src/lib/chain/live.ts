// The real chain, read-only, built from the network profile: the room contract's views, the account views (card watermark,
// KEM key, rotation confirmation) and what the verifier needs to judge a document against them. Nothing here writes. The
// contract is believed only if the code at its address hashes to a value the profile pins, and the RPC only if it reports
// the profile's EVM chain id: a node that is not diana, or an address with other code, is refused before any answer is used.
import {
	evmToQorAddress,
	LIRO,
	type NetworkProfile,
	policyFetch,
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
import { restKeyReader } from '../room/rest.ts';
import type { VerifyContextV2 } from '../verify/v2page.ts';
import type { AccountViews, RoomsViews } from './views.ts';
import { readerFromViews } from './views.ts';
import { viemAccountViews, viemRoomsViews } from './viem.ts';

type Hex = `0x${string}`;

export class LiveChainError extends Error {
	constructor(
		readonly code: 'NO_DEPLOYMENT' | 'WRONG_CHAIN' | 'WRONG_CODE',
		message: string
	) {
		super(message);
		this.name = 'LiveChainError';
	}
}

export interface LiveChain {
	profile: NetworkProfile;
	rooms: Hex;
	keyStatus: Hex;
	/** The block the room contract was deployed in: where an event scan starts. */
	deployBlock: bigint;
	views: RoomsViews;
	account: AccountViews;
	/** Resolves the ML-DSA key of a signer reference: an account's from the registry, an anonymous key from the reference itself. */
	keys: v2.SignerKeysV2;
	/** Refuses an RPC that is not the profile's chain and an address whose code is not a pinned one. Cached once it passes. */
	verifyIdentity(): Promise<{ codeHash: Hex }>;
	/** What `verifyV2` needs, after `verifyIdentity`. */
	verifyContext(): Promise<VerifyContextV2>;
}

export interface LiveChainOptions {
	profile?: NetworkProfile;
	/** A read client (tests); by default one over the profile's EVM RPC, with the shared network policy and CCIP-Read off. */
	client?: PublicClient;
	fetch?: typeof fetch;
}

const env = import.meta.env as Record<string, string | undefined>;

/** The live chain for this build's network profile, or null while the profile has no V2 deployment. */
export function liveChain(o: LiveChainOptions = {}): LiveChain | null {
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
	const f = o.fetch ?? policyFetch();
	const rooms = dep.rooms.address as Hex;
	const keyStatus = dep.keyStatus.address as Hex;
	const pinned = dep.rooms.codeHashes.map((h) => h.toLowerCase());

	const views = viemRoomsViews(client, rooms);
	const account = viemAccountViews(client, {
		keyStatus,
		...(rest ? { rest } : {}),
		fetch: f,
		bech32: (a20) => evmToQorAddress(bytesToHex(a20))
	});
	const keyReader = restKeyReader(rest ?? '', f);

	let identity: Promise<{ codeHash: Hex }> | undefined;
	const verifyIdentity = () => {
		if (!identity) {
			const mine = (async () => {
				const id = await client.getChainId();
				if (id !== profile.evmChainId)
					throw new LiveChainError(
						'WRONG_CHAIN',
						`the RPC reports chain ${id}, not ${profile.id} (${profile.evmChainId})`
					);
				const code = await client.getCode({ address: rooms });
				if (!code || code === '0x')
					throw new LiveChainError('WRONG_CODE', 'there is no contract at the room address');
				const codeHash = keccak256(code);
				if (!pinned.includes(codeHash.toLowerCase()))
					throw new LiveChainError(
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
		profile,
		rooms,
		keyStatus,
		deployBlock: BigInt(dep.deployBlock),
		views,
		account,
		keys,
		verifyIdentity,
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
