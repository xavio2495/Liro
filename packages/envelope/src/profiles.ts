import { DEFAULT_DEPLOYMENT, LIRO, NETWORK_POLICY } from "./config.js";

/**
 * Network profiles: everything that differs between one QoreChain network and another, in one frozen place.
 * The constants themselves (contract, code hash, owner pin) are still written once, in config.ts; the diana profile is
 * built from them, so no value is typed twice. The signer, the web app and the services read their network from here.
 *
 * Rules:
 *  - diana (testnet) is the default and the only network with a pinned deployment.
 *  - vladi (mainnet) is a profile so that code can name it, but it has NO deployment: every send is refused whatever
 *    the flags say, and selecting it needs an explicit opt-in. Its endpoints are not filled in: they must come from the
 *    environment (nothing here is guessed).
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
  readonly deployments: { readonly v1: ProfileDeployment | null };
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
    deployments: { v1: { ...DEFAULT_DEPLOYMENT } },
    gas: { cosmosMinGasPriceUqor: "0.1", evmBaseFeeWei: "100000000000" },
    facts: {
      // measured 2026-12-01
      type2TransactionsAccepted: true, // tx 0x3054c2e4…, effective 100 gwei
      cosmosGasPrice011Accepted: true, // tx 35CAAC94…
      blockTimeSeconds: 1.46,
      getLogsMaxBlockSpan: 10_000,
    },
    networkPolicy: NETWORK_POLICY,
  },
  vladi: {
    id: "vladi",
    chainId: "qorechain-vladi",
    evmChainId: 9801,
    mainnet: true,
    endpoints: {},
    deployments: { v1: null },
    gas: { cosmosMinGasPriceUqor: "0.1" },
    facts: {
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

/** The chain facts a send needs: refuses any network that has no pinned deployment, whatever else is true. */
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
