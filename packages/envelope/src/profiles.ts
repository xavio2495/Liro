import { DEFAULT_DEPLOYMENT, LIRO, NETWORK_POLICY } from "./config.js";

/**
 * Network profiles: everything that differs between one QoreChain network and another, in one frozen place.
 * The constants themselves (contract, code hash, owner pin) are still written once, in config.ts; the diana profile is
 * built from them, so no value is typed twice. The signer, the web app and the services read their network from here.
 *
 * Rules:
 *  - diana (testnet) is the default and the only network with a pinned deployment.
 *  - vladi (mainnet) is a profile so that code can name it, but it has NO deployment: every send is refused whatever
 *    the flags say, and selecting it needs an explicit opt-in. Its public endpoints are the ones QoreChain's own
 *    documentation lists, each checked read-only (the EVM one answers chain id 0x2649 = 9801): they are there so that
 *    block headers and state can be VERIFIED (the light client), never to send anything.
 *  - Selecting an unknown network, or mainnet without the opt-in, fails closed with a ProfileError.
 */
export type ProfileId = "diana" | "vladi";

export interface ProfileDeployment {
  readonly contract: string;
  readonly codeHash: string;
  readonly owner: string;
  readonly ownerKeyFingerprint: string;
  readonly startBlock: number;
}

/** A v2 contract: its address and the SET of code hashes a reader accepts (no proxies, so each release is a new hash). */
export interface ProfileContract {
  readonly address: string;
  readonly codeHashes: readonly string[];
}

/** The v2 deployment of one network. Absent (`null`) until a v2 contract set is deployed and reviewed. */
export interface ProfileV2Deployment {
  readonly rooms: ProfileContract;
  readonly keyStatus: ProfileContract;
  readonly council?: ProfileContract;
  /** the escrow behind paid access; absent until one is deployed and reviewed (`address` is then its address) */
  readonly escrow?: ProfileContract;
  readonly deployBlock: number;
}

/** Off-chain services and the limits of the public gateways in front of the chain. */
export interface ProfileServices {
  /**
   * Largest HTTP request body the public gateways accept, in bytes. MEASURED (CHAIN-FACTS.md): a 127.5 KiB body is
   * served and a 128.3 KiB body gets an HTML 403 (not a JSON-RPC error), so the default stays under 128 KiB. A batch
   * is sized by this AND by gas, and a 403 HTML answer is treated as "request too large".
   */
  readonly maxRequestBytes: number;
  readonly gateway?: string;
  readonly relay?: string;
  readonly sponsor?: string;
  readonly indexer?: string;
}

/**
 * What a light client needs to verify block headers on this network. The checkpoint is the one value taken on trust:
 * a block (height and hash) the verifier starts from. It goes stale: a header older than the trusting period is no
 * longer trusted (validators can unbond and then sign anything), so a checkpoint older than that CANNOT be used and
 * must be replaced out of band.
 *
 * REFRESH (every release, and whenever a client reports the checkpoint expired):
 *   1. Run, against your own node if you have one:
 *        node packages/lightproof/scripts/capture-checkpoint.mjs --network <id> --rpc <rpc> --rest <rest>
 *      It prints a recent finalized height, the block hash and the block time, and checks the unbonding period.
 *   2. Compare the printed hash with a second source you trust (a block explorer, someone else's node). One public
 *      operator serves every endpoint today, so a second source is a different channel, not a different operator.
 *   3. Put height, hash and time here, and rerun the package tests: they re-derive the hash from the captured header
 *      and check its commit before the pin is accepted.
 * A client that keeps the newest header it verified (`TrustedHeaderChain.latestTrusted`) and uses it again within the
 * trusting period does not need a fresh pin; one that was away longer does.
 */
export interface ProfileLightClient {
  readonly checkpoint: { readonly height: number; readonly hash: string; readonly time: string };
  /** how long a verified header stays trusted: two thirds of the unbonding period (never above 20 days) */
  readonly trustingPeriodSeconds: number;
  /** the validators' unbonding period, read from /cosmos/staking/v1beta1/params */
  readonly unbondingSeconds: number;
}

export interface NetworkProfile {
  readonly id: ProfileId;
  /** Cosmos chain id. */
  readonly chainId: string;
  readonly evmChainId: number;
  readonly mainnet: boolean;
  /** Public gateways. Left undefined where they have not been verified: the caller must supply them. */
  readonly endpoints: {
    readonly rest?: string;
    readonly rpc?: string;
    readonly evmRpc?: string;
  };
  /** Pinned deployments. `null` means there is none on this network, so nothing can be sent to it. */
  readonly deployments: {
    readonly v1: ProfileDeployment | null;
    readonly v2: ProfileV2Deployment | null;
  };
  readonly services: ProfileServices;
  /** Header verification settings, or null where no checkpoint is pinned (a light client then refuses to start). */
  readonly lightClient: ProfileLightClient | null;
  /** Measured fee facts, for documentation and sanity checks (the signer's own policy lives in its gas.ts). */
  readonly gas: { readonly cosmosMinGasPriceUqor: string; readonly evmBaseFeeWei?: string };
  /** Results of the on-chain checks of DESIGN-V2 §10.2 for this network; absent means not yet verified. */
  readonly facts: Readonly<Record<string, boolean | number | string>>;
  readonly networkPolicy: typeof NETWORK_POLICY;
}

export type ProfileErrorCode = "UNKNOWN_NETWORK" | "MAINNET_NOT_ENABLED" | "NO_DEPLOYMENT";

export class ProfileError extends Error {
  constructor(
    readonly code: ProfileErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "ProfileError";
  }
}

const deepFreeze = <T>(o: T): T => {
  if (o && typeof o === "object") {
    for (const v of Object.values(o as object)) deepFreeze(v);
    Object.freeze(o);
  }
  return o;
};

export const PROFILES: Readonly<Record<ProfileId, NetworkProfile>> = deepFreeze({
  diana: {
    id: "diana",
    chainId: LIRO.chainId,
    evmChainId: LIRO.evmChainId,
    mainnet: false,
    endpoints: {
      rest: "https://api-testnet.qore.host",
      rpc: "https://rpc-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
    },
    deployments: {
      v1: { ...DEFAULT_DEPLOYMENT },
      // Deployed 2026-12-02 from the `deployer` account (qor14nmulrthfhgzslrk49z2v6wyf7yny8tl5mthwu), each accepted only
      // after its runtime code matched the reviewed pin and its read-backs passed. LiroKeyStatus tx
      // 0xeb4dee73…f4d6 (block 11146406), LiroRooms tx 0xd7f19ce7…e422 (block 11146424), LiroCouncil tx 0xf1e8ef54…34c1
      // (block 11146440; 2-of-3 of owner, alice, bob; 48 h delay).
      v2: {
        keyStatus: {
          address: "0x1cd2ff669be522e7594c3bae6a1ea89764bd2500",
          codeHashes: ["0x409ac3d1834d2dd15a10f205764f4bbee4ae2dfd22112b6be20ffb7e3e6f109a"],
        },
        rooms: {
          address: "0xad586c2d03d6e077483e208228511a9c1e0a2c7c",
          codeHashes: ["0x5ba947bfa8e26f8a53a1351a0a67d923fee248d8380c4c056b586e6ba20efdd3"],
        },
        council: {
          address: "0x9198aa824f59a5db0ed31aacbd522882706067f2",
          codeHashes: ["0x5466acd90962c5301e98d4dd412526660f28da268f6f47ca5d7d1dcee27e961b"],
        },
        deployBlock: 11146406,
      },
    },
    services: { maxRequestBytes: 120_000 },
    // pinned 2026-12-02 (see ProfileLightClient for how to refresh it); unbonding read from the chain's staking params
    lightClient: {
      checkpoint: {
        height: 11157688,
        hash: "2b3c0f6279ae941beb7c17951a039dae4d6381332c4415c212470551503d6cb3",
        time: "2026-12-02T17:01:54.61545923Z",
      },
      trustingPeriodSeconds: 14 * 24 * 3600,
      unbondingSeconds: 1814400,
    },
    gas: { cosmosMinGasPriceUqor: "0.1", evmBaseFeeWei: "100000000000" },
    facts: {
      // measured 2026-12-01
      type2TransactionsAccepted: true, // tx 0x3054c2e4…, effective 100 gwei
      cosmosGasPrice011Accepted: true, // tx 35CAAC94…
      blockTimeSeconds: 1.46,
      getLogsMaxBlockSpan: 10_000,
      // from CHAIN-FACTS.md (dev-tester's read-only probes, 2026-12-01)
      txMaxGas: 30_000_000, // enforced at submission; eth_call and estimateGas accept more
      blockGasLimit: 500_000_000,
      eip7623CalldataFloor: true, // a data-only tx costs 21,000 + 10 x tokens (40 gas per non-zero byte)
      eventsInLastResultsHash: false, // a header proves success and gas, not events: logHead is required
      keepsFullHistory: false, // earliest block about 39 days back: the indexer keeps its own data
      bn254Precompiles: true,
      ops14CreateUnderScopedWindowVerified: false,
    },
    networkPolicy: NETWORK_POLICY,
  },
  vladi: {
    id: "vladi",
    chainId: "qorechain-vladi",
    evmChainId: 9801,
    mainnet: true,
    endpoints: {
      rest: "https://api.qore.host",
      rpc: "https://rpc.qore.host",
      evmRpc: "https://evm.qore.host",
    },
    deployments: { v1: null, v2: null },
    services: { maxRequestBytes: 120_000 },
    // pinned 2026-12-02. Read-only: mainnet has no deployment, so nothing here can be used to send anything.
    lightClient: {
      checkpoint: {
        height: 4526598,
        hash: "044c0785cf17fd82d8e2e9241f8e175777206532a1ca81acde442db504039dd6",
        time: "2026-12-02T16:45:12.923143366Z",
      },
      trustingPeriodSeconds: 14 * 24 * 3600,
      unbondingSeconds: 1814400,
    },
    gas: { cosmosMinGasPriceUqor: "0.1" },
    facts: {
      keepsFullHistory: true,
      txMaxGas: 30_000_000,
      possessionProvenReadableByRest: true,
      // from the read-only probes of 2026-11-24: custom precompiles and the qor_ namespace do not exist on mainnet
      customPrecompiles: false,
      qorRpcNamespace: false,
    },
    networkPolicy: NETWORK_POLICY,
  },
}) as Readonly<Record<ProfileId, NetworkProfile>>;

export const DEFAULT_PROFILE: ProfileId = "diana";

/** Set to "1" to select a mainnet profile at all. Selecting is not sending: see assertCanSend. */
export const MAINNET_OPT_IN_VAR = "LIRO_I_UNDERSTAND_MAINNET";

const isProfileId = (id: string): id is ProfileId => Object.hasOwn(PROFILES, id);

/** The profile named by LIRO_NETWORK (default diana). Unknown ids and mainnet without the opt-in are refused. */
export function profileFromEnv(env: Readonly<Record<string, string | undefined>>): NetworkProfile {
  const id = (env.LIRO_NETWORK ?? DEFAULT_PROFILE).trim().toLowerCase();
  if (!isProfileId(id)) {
    throw new ProfileError(
      "UNKNOWN_NETWORK",
      `unknown network "${id}": use ${Object.keys(PROFILES).join(" or ")}`,
    );
  }
  const profile = PROFILES[id];
  if (profile.mainnet && env[MAINNET_OPT_IN_VAR] !== "1") {
    throw new ProfileError(
      "MAINNET_NOT_ENABLED",
      `${id} is a mainnet profile: set ${MAINNET_OPT_IN_VAR}=1 to select it. Nothing is reviewed or deployed for mainnet, so even then every send is refused.`,
    );
  }
  return profile;
}

/**
 * The chain facts a send needs: refuses any network that has no pinned deployment, whatever else is true. A network
 * with only a v2 deployment is not sendable yet either: the signer's writes are v1 until the v2 code lands (and v2
 * adds its own checks), so this still reads the v1 deployment.
 */
export function assertCanSend(profile: NetworkProfile): ProfileDeployment {
  const deployment = profile.deployments.v1;
  if (!deployment) {
    throw new ProfileError(
      "NO_DEPLOYMENT",
      `${profile.id} has no pinned Liro deployment: nothing is sent to it`,
    );
  }
  return deployment;
}
