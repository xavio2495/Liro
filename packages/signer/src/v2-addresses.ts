import { PROFILES, type ProfileId } from "@liro/envelope";
import type { Network } from "./config.js";

/**
 * Where the V2 contracts are: an environment variable names one explicitly (a redeploy, a test network); otherwise the
 * network profile's pinned deployment is used, so on diana the bridge, the watermark reader and the deploy guard need no
 * setup. Mainnet has no V2 deployment and nothing is guessed for it.
 */
export interface V2Addresses {
  rooms?: string;
  keyStatus?: string;
}

export function v2Addresses(
  net: Pick<Network, "profile">,
  env: NodeJS.ProcessEnv = process.env,
): V2Addresses {
  const pinned = PROFILES[(net.profile ?? "diana") as ProfileId]?.deployments.v2 ?? null;
  const rooms = env.LIRO_ROOMS_ADDRESS?.trim() || pinned?.rooms.address;
  const keyStatus = env.LIRO_KEY_STATUS_ADDRESS?.trim() || pinned?.keyStatus.address;
  return { ...(rooms ? { rooms } : {}), ...(keyStatus ? { keyStatus } : {}) };
}
