import { describe, expect, it } from "vitest";
import { DEFAULT_DEPLOYMENT, LIRO, NETWORK_POLICY } from "../src/config.js";
import {
  assertCanSend,
  DEFAULT_PROFILE,
  MAINNET_OPT_IN_VAR,
  PROFILES,
  ProfileError,
  profileFromEnv,
} from "../src/profiles.js";

const code = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (e) {
    return e instanceof ProfileError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("the diana profile is built from the existing pins, not retyped", () => {
  const d = PROFILES.diana;
  it("same chain ids, same deployment, same policy object", () => {
    expect(d.chainId).toBe(LIRO.chainId);
    expect(d.evmChainId).toBe(LIRO.evmChainId);
    expect(d.deployments.v1).toEqual(DEFAULT_DEPLOYMENT);
    expect(d.networkPolicy).toBe(NETWORK_POLICY);
    expect(d.mainnet).toBe(false);
  });
  it("endpoints are the public testnet gateways, all https", () => {
    for (const u of Object.values(d.endpoints))
      expect(u).toMatch(/^https:\/\/[a-z-]+\.qore\.host$/);
  });
  it("records the measured facts (type-2 txs, 0.11 uqor/gas)", () => {
    expect(d.facts.type2TransactionsAccepted).toBe(true);
    expect(d.facts.cosmosGasPrice011Accepted).toBe(true);
  });
});

describe("the vladi (mainnet) profile is a name, not a target", () => {
  const v = PROFILES.vladi;
  it("has its ids, the documented public endpoints (read-only use) and no deployment", () => {
    expect(v.chainId).toBe("qorechain-vladi");
    expect(v.evmChainId).toBe(9801);
    expect(v.mainnet).toBe(true);
    expect(v.endpoints).toEqual({
      rest: "https://api.qore.host",
      rpc: "https://rpc.qore.host",
      evmRpc: "https://evm.qore.host",
    });
    expect(v.deployments.v1).toBeNull();
    expect(v.facts.customPrecompiles).toBe(false);
  });
  it("every send is refused, whatever the flags: assertCanSend throws NO_DEPLOYMENT", () => {
    expect(code(() => assertCanSend(v))).toBe("NO_DEPLOYMENT");
    expect(assertCanSend(PROFILES.diana)).toEqual(DEFAULT_DEPLOYMENT);
  });
});

describe("profileFromEnv fails closed", () => {
  it("defaults to diana", () => {
    expect(DEFAULT_PROFILE).toBe("diana");
    expect(profileFromEnv({})).toBe(PROFILES.diana);
    expect(profileFromEnv({ LIRO_NETWORK: " DIANA " })).toBe(PROFILES.diana);
  });
  it("an unknown id is UNKNOWN_NETWORK, including prototype-ish names", () => {
    for (const bad of [
      "mainnet",
      "testnet",
      "",
      "x",
      "constructor",
      "__proto__",
      "toString",
      "hasOwnProperty",
    ]) {
      expect(
        code(() => profileFromEnv({ LIRO_NETWORK: bad })),
        JSON.stringify(bad),
      ).toBe("UNKNOWN_NETWORK");
    }
  });
  it("mainnet without the opt-in is MAINNET_NOT_ENABLED; only the exact value 1 opts in", () => {
    expect(code(() => profileFromEnv({ LIRO_NETWORK: "vladi" }))).toBe("MAINNET_NOT_ENABLED");
    for (const v of ["0", "true", "yes", "", " 1", "1 "]) {
      expect(
        code(() => profileFromEnv({ LIRO_NETWORK: "vladi", [MAINNET_OPT_IN_VAR]: v })),
        v,
      ).toBe("MAINNET_NOT_ENABLED");
    }
    expect(profileFromEnv({ LIRO_NETWORK: "vladi", [MAINNET_OPT_IN_VAR]: "1" })).toBe(
      PROFILES.vladi,
    );
  });
  it("even with the opt-in, mainnet still cannot send", () => {
    const p = profileFromEnv({ LIRO_NETWORK: "vladi", [MAINNET_OPT_IN_VAR]: "1" });
    expect(code(() => assertCanSend(p))).toBe("NO_DEPLOYMENT");
  });
});

describe("the v2 shape", () => {
  it("has a v2 deployment on diana (deployed 2026-12-02, pinned by code hash) and none on mainnet", () => {
    expect(PROFILES.vladi.deployments.v2).toBeNull();
    const v2 = PROFILES.diana.deployments.v2;
    expect(v2?.deployBlock).toBe(11146406);
    for (const c of [v2?.keyStatus, v2?.rooms, v2?.council]) {
      expect(c?.address).toMatch(/^0x[0-9a-f]{40}$/);
      expect(c?.codeHashes).toHaveLength(1);
      expect(c?.codeHashes[0]).toMatch(/^0x[0-9a-f]{64}$/);
    }
  });
  it("carries the measured request-size limit (under the gateways' 128 KiB) and the chain facts", () => {
    for (const p of Object.values(PROFILES)) {
      expect(p.services.maxRequestBytes).toBe(120_000);
      expect(p.services.maxRequestBytes).toBeLessThan(128 * 1024);
      expect(p.facts.txMaxGas).toBe(30_000_000);
    }
    expect(PROFILES.diana.facts.eventsInLastResultsHash).toBe(false);
    expect(PROFILES.diana.facts.keepsFullHistory).toBe(false);
    expect(PROFILES.vladi.facts.keepsFullHistory).toBe(true);
  });
  it("is frozen like the rest (services and the nested deployments)", () => {
    expect(Object.isFrozen(PROFILES.diana.services)).toBe(true);
    expect(() => {
      (PROFILES.diana.services as { maxRequestBytes: number }).maxRequestBytes = 1;
    }).toThrow();
  });
});

describe("the profiles are frozen all the way down", () => {
  it("nothing can be changed at run time", () => {
    for (const p of Object.values(PROFILES)) {
      expect(Object.isFrozen(p)).toBe(true);
      expect(Object.isFrozen(p.endpoints)).toBe(true);
      expect(Object.isFrozen(p.deployments)).toBe(true);
      expect(Object.isFrozen(p.facts)).toBe(true);
    }
    expect(Object.isFrozen(PROFILES)).toBe(true);
    expect(() => {
      (PROFILES.diana.endpoints as { rest?: string }).rest = "https://evil.example";
    }).toThrow();
  });
  it("the diana profile's deployment is a copy, so the shared DEFAULT_DEPLOYMENT is not the object being frozen twice", () => {
    expect(PROFILES.diana.deployments.v1).not.toBe(DEFAULT_DEPLOYMENT);
  });
});
