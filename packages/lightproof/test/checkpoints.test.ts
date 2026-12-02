import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { PROFILES, type ProfileId } from "../../envelope/src/profiles.js";
import {
  bytesToHex,
  ChainTrustError,
  headerHash,
  MAX_TRUSTING_PERIOD_MS,
  nativeCommitVerifier,
  type RpcValidator,
  type SignedHeader,
  TrustedHeaderChain,
  timeMs,
  validatorSetHash,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));

interface CheckpointFixture {
  chainId: string;
  height: number;
  hash: string;
  time: string;
  signedHeader: SignedHeader;
  validators: RpcValidator[];
  nextValidators: RpcValidator[];
  unbondingSeconds: number;
}

const fixtures: Record<ProfileId, CheckpointFixture> = JSON.parse(
  readFileSync(join(here, "fixtures", "checkpoints.json"), "utf8"),
);

describe.each(["diana", "vladi"] as const)("the pinned checkpoint of %s", (id) => {
  const profile = PROFILES[id];
  const lc = profile.lightClient;
  const fx = fixtures[id];

  it("is in the profile, for the chain the profile names, with the endpoints to verify headers from", () => {
    expect(lc).not.toBeNull();
    expect(profile.endpoints.rpc).toMatch(/^https:\/\//);
    expect(profile.endpoints.evmRpc).toMatch(/^https:\/\//);
    expect(fx.chainId).toBe(profile.chainId);
    expect(fx.signedHeader.header.chain_id).toBe(profile.chainId);
  });

  it("is a block whose hash is recomputed from its header, and which a quorum of its validators signed", async () => {
    if (!lc) throw new Error("no light client settings");
    expect(lc.checkpoint.hash).toMatch(/^[0-9a-f]{64}$/);
    const hash = bytesToHex(headerHash(fx.signedHeader.header));
    expect(hash).toBe(lc.checkpoint.hash);
    expect(fx.signedHeader.commit.block_id.hash.toLowerCase()).toBe(hash);
    expect(Number(fx.signedHeader.header.height)).toBe(lc.checkpoint.height);
    expect(fx.signedHeader.header.time).toBe(lc.checkpoint.time);
    const facts = await nativeCommitVerifier.inspect(
      fx.signedHeader,
      { validators: fx.validators },
      profile.chainId,
    );
    expect(facts.signedPower * 3n).toBeGreaterThan(facts.totalPower * 2n);
    expect(facts.invalidSignatures).toBe(0);
    expect(bytesToHex(validatorSetHash({ validators: fx.nextValidators }))).toBe(
      fx.signedHeader.header.next_validators_hash.toLowerCase(),
    );
  });

  it("starts a chain: the pinned block is served and its app hash is the header's", async () => {
    if (!lc) throw new Error("no light client settings");
    const chain = new TrustedHeaderChain({
      checkpoint: {
        chainId: profile.chainId,
        height: lc.checkpoint.height,
        hash: lc.checkpoint.hash,
      },
      verifier: nativeCommitVerifier,
      trustingPeriodMs: lc.trustingPeriodSeconds * 1000,
      source: {
        signedHeader: async () => structuredClone(fx.signedHeader),
        validatorSet: async (h) => ({
          validators: structuredClone(
            h === lc.checkpoint.height ? fx.validators : fx.nextValidators,
          ),
        }),
        latestHeight: async () => lc.checkpoint.height,
      },
      now: () => timeMs(lc.checkpoint.time) + 3600_000,
    });
    const h = await chain.headerAt(lc.checkpoint.height);
    expect(bytesToHex(h.appHash)).toBe(fx.signedHeader.header.app_hash.toLowerCase());
  });

  it("has a trusting period of two thirds of the unbonding period, and never above 20 days", () => {
    if (!lc) throw new Error("no light client settings");
    expect(lc.unbondingSeconds).toBe(fx.unbondingSeconds);
    expect(lc.trustingPeriodSeconds).toBeLessThanOrEqual(Math.floor((lc.unbondingSeconds * 2) / 3));
    expect(lc.trustingPeriodSeconds * 1000).toBeLessThanOrEqual(MAX_TRUSTING_PERIOD_MS);
  });

  it("is refused for any step once it is older than the trusting period (it has to be replaced out of band)", async () => {
    if (!lc) throw new Error("no light client settings");
    const chain = new TrustedHeaderChain({
      checkpoint: {
        chainId: profile.chainId,
        height: lc.checkpoint.height,
        hash: lc.checkpoint.hash,
      },
      verifier: nativeCommitVerifier,
      trustingPeriodMs: lc.trustingPeriodSeconds * 1000,
      source: {
        signedHeader: async () => structuredClone(fx.signedHeader),
        validatorSet: async () => ({ validators: structuredClone(fx.validators) }),
        latestHeight: async () => lc.checkpoint.height + 10,
      },
      now: () => timeMs(lc.checkpoint.time) + (lc.trustingPeriodSeconds + 60) * 1000,
    });
    await expect(chain.headerAt(lc.checkpoint.height + 1)).rejects.toSatisfy(
      (e) => e instanceof ChainTrustError && e.code === "EXPIRED",
    );
  });
});
