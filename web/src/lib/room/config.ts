// What the page reads and what it pins. The defaults come from @liro/envelope (the one home of the Liro constants);
// a build can point at another deployment with VITE_* variables, and a page that does so says it is not the default room.
import { DEFAULT_DEPLOYMENT, LIRO } from '@liro/envelope';

const env = import.meta.env as Record<string, string | undefined>;

export const CONFIG = {
	chainId: LIRO.chainId,
	evmChainId: LIRO.evmChainId,
	appId: LIRO.appId,
	purpose: LIRO.purpose,
	contract: env.VITE_LIRO_CONTRACT ?? DEFAULT_DEPLOYMENT.contract,
	/** keccak256 of the runtime code of the room contract this page trusts (the owner is an immutable in it). */
	codeHash: env.VITE_LIRO_CODEHASH ?? DEFAULT_DEPLOYMENT.codeHash,
	/** The deployment's owner and the fingerprint of its ML-DSA key; only the default deployment has a pin. */
	owner: DEFAULT_DEPLOYMENT.owner,
	ownerKeyFingerprint: DEFAULT_DEPLOYMENT.ownerKeyFingerprint,
	startBlock: BigInt(env.VITE_START_BLOCK ?? DEFAULT_DEPLOYMENT.startBlock),
	evmRpc: env.VITE_EVM_RPC ?? 'https://evm-testnet.qore.host',
	rest: env.VITE_REST ?? 'https://api-testnet.qore.host'
} as const;

export const isDefaultContract = (contract: string) =>
	contract.toLowerCase() === DEFAULT_DEPLOYMENT.contract;
