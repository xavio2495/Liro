// "Check this against block headers": the same version-2 verification, with every chain fact proven from signed block headers
// instead of asked of a node. It either says what the headers back, or it fails in one plain sentence. It NEVER falls back to
// the unproven answer: a failed proof, a stale checkpoint or an unreachable node is a failure to check, not a pass.
import { LIRO, type NetworkProfile } from '@liro/envelope';
import {
	ChainTrustError,
	type CheckpointStore,
	confirmRotation,
	openLightClient,
	ProofError,
	rpcTxSource,
	type TrustReport,
	trustReport
} from '@liro/lightproof';
import { runV2, type V2Drop, type V2Result } from '../verify/v2page.ts';
import { lightContext } from './reader.ts';

export const LIGHT_COPY = {
	noPin:
		'This network has no pinned checkpoint, so its block headers cannot be checked. Nothing was checked against headers.',
	expired:
		'The checkpoint built into this page is too old to start from, so the page needs a newer release. Nothing was checked against headers.',
	proof:
		'A proof from the node did NOT verify. Do not trust what this node says. Nothing was checked against headers.',
	trust: (code: string) =>
		`Checking the block headers failed (${code}). Nothing was checked against headers.`,
	unreachable: 'The block headers could not be read just now. Nothing was checked against headers.'
} as const;

export class LightCheckFailed extends Error {
	constructor(
		readonly code: string,
		message: string
	) {
		super(message);
		this.name = 'LightCheckFailed';
	}
}

export interface LightOutcome {
	result: V2Result;
	trust: TrustReport;
	startedFrom: 'pinned' | 'stored';
}

export interface LightDeps {
	profile: NetworkProfile;
	store?: CheckpointStore;
	fetch?: typeof fetch;
	now?: () => number;
	/** tests: the client (default: lightproof over the profile's endpoints) */
	open?: typeof openLightClient;
}

export function asFailure(e: unknown): LightCheckFailed {
	if (e instanceof LightCheckFailed) return e;
	if (e instanceof ChainTrustError)
		return new LightCheckFailed(
			e.code,
			e.code === 'EXPIRED' ? LIGHT_COPY.expired : LIGHT_COPY.trust(e.code)
		);
	if (e instanceof ProofError) return new LightCheckFailed('PROOF', LIGHT_COPY.proof);
	return new LightCheckFailed('UNREACHABLE', LIGHT_COPY.unreachable);
}

export async function runWithHeaders(drop: V2Drop, d: LightDeps): Promise<LightOutcome> {
	const { profile } = d;
	const lc = profile.lightClient;
	const dep = profile.deployments.v2;
	if (!lc || !dep) throw new LightCheckFailed('NO_PIN', LIGHT_COPY.noPin);
	const cometRpc = profile.endpoints.rpc;
	if (!cometRpc) throw new LightCheckFailed('NO_PIN', LIGHT_COPY.noPin);
	try {
		const client = await (d.open ?? openLightClient)({
			chainId: profile.chainId,
			checkpoint: { chainId: profile.chainId, ...lc.checkpoint },
			cometRpc,
			...(profile.endpoints.evmRpc ? { evmRpc: profile.endpoints.evmRpc } : {}),
			trustingPeriodSeconds: lc.trustingPeriodSeconds,
			...(d.store ? { store: d.store } : {}),
			...(d.fetch ? { fetch: d.fetch } : {}),
			...(d.now ? { now: d.now } : {})
		});
		const built = await lightContext({
			client,
			height: await client.latestStateHeight(),
			roomsAddress: dep.rooms.address,
			keyStatusAddress: dep.keyStatus.address,
			pinnedCodeHashes: dep.rooms.codeHashes.map((h) => h.toLowerCase()),
			expected: {
				chainId: profile.chainId,
				evmChainId: profile.evmChainId,
				appId: LIRO.appId,
				purpose: LIRO.purpose
			},
			rotation: (cert) =>
				confirmRotation({
					headers: client.chain,
					source: rpcTxSource({ cometRpc, ...(d.fetch ? { fetch: d.fetch } : {}) }),
					txHash: cert.rotationTxHash,
					height: Number(cert.rotationHeight),
					expectedAccount: cert.account
				})
		});
		const result = await runV2(drop, built.ctx);
		// the verifier turns some failed reads into "not checked": a run that had one is not "checked against headers"
		if (built.failures.length > 0) throw asFailure(built.failures[0]);
		await client.persist().catch(() => false);
		return {
			result,
			trust: trustReport(built.header, client.witnessCount),
			startedFrom: client.startedFrom
		};
	} catch (e) {
		throw asFailure(e);
	}
}
