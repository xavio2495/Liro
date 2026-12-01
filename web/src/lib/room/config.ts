// What the page reads and what it pins. The defaults come from @liro/envelope (the one home of the Liro constants);
// a build can point at another deployment with VITE_* variables, and a page that does so says it is not the default room.
import { DEFAULT_DEPLOYMENT, LIRO, profileFromEnv } from '@liro/envelope';

const env = import.meta.env as Record<string, string | undefined>;

// The network is a build setting, like the gateways: diana by default; mainnet needs its own opt-in and, having no
// pinned deployment, can only be read through VITE_LIRO_CONTRACT and VITE_LIRO_CODEHASH.
const profile = profileFromEnv({
	LIRO_NETWORK: env.VITE_LIRO_NETWORK,
	LIRO_I_UNDERSTAND_MAINNET: env.VITE_LIRO_I_UNDERSTAND_MAINNET
});
const deployment = profile.deployments.v1;

export const CONFIG = {
	chainId: profile.chainId,
	evmChainId: profile.evmChainId,
	appId: LIRO.appId,
	purpose: LIRO.purpose,
	contract: env.VITE_LIRO_CONTRACT ?? deployment?.contract ?? '',
	/** keccak256 of the runtime code of the room contract this page trusts (the owner is an immutable in it). */
	codeHash: env.VITE_LIRO_CODEHASH ?? deployment?.codeHash ?? '',
	/** The deployment's owner and the fingerprint of its ML-DSA key; only the default deployment has a pin. */
	owner: deployment?.owner ?? '',
	ownerKeyFingerprint: deployment?.ownerKeyFingerprint ?? '',
	startBlock: BigInt(env.VITE_START_BLOCK ?? deployment?.startBlock ?? 0),
	evmRpc: env.VITE_EVM_RPC ?? profile.endpoints.evmRpc ?? '',
	rest: env.VITE_REST ?? profile.endpoints.rest ?? ''
} as const;

/** Which network this build reads. */
export const NETWORK = profile.id;

export const isDefaultContract = (contract: string) =>
	contract.toLowerCase() === DEFAULT_DEPLOYMENT.contract;
