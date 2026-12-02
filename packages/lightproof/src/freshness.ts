/**
 * How old a pinned checkpoint is, and whether that is acceptable for a release. A checkpoint older than the trusting
 * period cannot be used at all (clients refuse it), so a release must be cut well inside that window: the check fails
 * a release build past `failDays` and warns past `warnDays`, leaving the time between them to refresh the pin.
 */
import { timeMs } from "./cometbft.js";

export type Freshness = "ok" | "warn" | "stale";

export interface CheckpointAge {
  network: string;
  /** the block time of the pinned checkpoint */
  pinnedAt: string;
  ageDays: number;
  status: Freshness;
}

export interface FreshnessLimits {
  /** older than this: a warning (default 7 days) */
  warnDays?: number;
  /** older than this: the check fails (default 10 days) */
  failDays?: number;
}

interface ProfileLike {
  lightClient: { checkpoint: { time: string }; trustingPeriodSeconds: number } | null;
}

/** The age of every pinned checkpoint. A profile with no pin is skipped (it cannot start a light client at all). */
export function checkpointFreshness(
  profiles: Readonly<Record<string, ProfileLike>>,
  nowMs: number,
  limits: FreshnessLimits = {},
): CheckpointAge[] {
  const warn = limits.warnDays ?? 7;
  const fail = limits.failDays ?? 10;
  if (!(warn > 0) || !(fail >= warn))
    throw new RangeError("warnDays must be positive and not above failDays");
  const out: CheckpointAge[] = [];
  for (const [network, p] of Object.entries(profiles)) {
    if (!p.lightClient) continue;
    const ageDays = (nowMs - timeMs(p.lightClient.checkpoint.time)) / 86_400_000;
    if (fail * 86_400 >= p.lightClient.trustingPeriodSeconds) {
      throw new RangeError(
        `${network}: failDays must be below the trusting period, or a release could ship an unusable pin`,
      );
    }
    out.push({
      network,
      pinnedAt: p.lightClient.checkpoint.time,
      ageDays: Math.round(ageDays * 100) / 100,
      status: ageDays > fail ? "stale" : ageDays > warn ? "warn" : "ok",
    });
  }
  return out;
}
