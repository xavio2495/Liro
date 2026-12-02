import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { AnchorStore } from "../src/anchor.js";
import { parseSponsorConfig } from "../src/config.js";
import { createSponsor } from "../src/sponsor.js";
import { SponsorStore } from "../src/store.js";

const GRANTER = `qor1${"q".repeat(37)}qp`;

describe("createSponsor", () => {
  const make = () =>
    createSponsor({
      config: parseSponsorConfig({
        LIRO_PROFILE: "dev",
        ALLOWED_ORIGINS: "https://app.example.eu",
      }),
      chain: {
        keysOf: async () => ({ pqc: false, kem: false }),
        allowanceOf: async () => null,
      },
      tx: {
        grant: async () => ({ txHash: "G" }),
        revoke: async () => ({ txHash: "R" }),
      },
      granterAddress: GRANTER,
      store: new SponsorStore(":memory:"),
      clock: new ManualClock(1_800_000_000),
    });

  it("answers the health check and names the sponsor as the fee granter", async () => {
    const s = make();
    const h = await s.app.request("/healthz");
    expect(h.status).toBe(204);
    const c = await s.app.request("/v1/config");
    expect(c.status).toBe(200);
    expect(JSON.stringify(await c.json())).toContain(GRANTER);
    s.store.close();
  });

  it("exposes metrics and a sweep that has nothing to do", async () => {
    const s = make();
    expect(await s.onboard.sweep()).toEqual({ revoked: 0 });
    expect(typeof s.metrics.render()).toBe("string");
    s.store.close();
  });
});

describe("createSponsor with anchoring", () => {
  it("serves /v1/anchor and /v1/status, and answers 404 for them when anchoring is off", async () => {
    const off = createSponsor({
      config: parseSponsorConfig({
        LIRO_PROFILE: "dev",
        ALLOWED_ORIGINS: "https://app.example.eu",
      }),
      chain: { keysOf: async () => ({ pqc: false, kem: false }), allowanceOf: async () => null },
      tx: { grant: async () => ({ txHash: "G" }), revoke: async () => ({ txHash: "R" }) },
      granterAddress: GRANTER,
      store: new SponsorStore(":memory:"),
    });
    expect((await off.app.request("/v1/status/" + "0".repeat(24))).status).toBe(404);
    off.store.close();

    const on = createSponsor({
      config: parseSponsorConfig({
        LIRO_PROFILE: "dev",
        ALLOWED_ORIGINS: "https://app.example.eu",
      }),
      chain: { keysOf: async () => ({ pqc: false, kem: false }), allowanceOf: async () => null },
      tx: { grant: async () => ({ txHash: "G" }), revoke: async () => ({ txHash: "R" }) },
      granterAddress: GRANTER,
      store: new SponsorStore(":memory:"),
      anchor: {
        store: new AnchorStore(":memory:"),
        check: {
          check: async () => ({
            roomId: "a".repeat(64),
            docId: "d".repeat(64),
            epoch: "0",
            manifestHash: "b".repeat(64),
            prevManifestHash: "0".repeat(64),
            formatVersion: 2,
            memberRoot: "c".repeat(64),
          }),
        },
        tx: { submit: async () => ({ txHash: "T", block: 7 }), isAnchored: async () => false },
      },
    });
    const post = await on.app.request("/v1/anchor", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": "2" },
      body: "{}",
    });
    expect(post.status).toBe(202);
    const { id } = (await post.json()) as { id: string };
    await on.anchor?.drain();
    const st = await on.app.request(`/v1/status/${id}`);
    expect(await st.json()).toMatchObject({ state: "included", txHash: "T", block: 7 });
    on.store.close();
  });
});

describe("anchoring configuration", () => {
  const base = { LIRO_PROFILE: "dev", ALLOWED_ORIGINS: "https://app.example.eu" };
  const on = {
    ...base,
    ROOMS_ADDRESS: "0x1111111111111111111111111111111111111111",
    CHAIN_RPC_URLS: "https://rpc.example.eu",
    CHAIN_ID: "9800",
    ROOMS_CODE_HASHES: `0x${"AB".repeat(32)}`,
  };

  it("is off without a rooms address, and parsed and pinned with one", () => {
    expect(parseSponsorConfig(base).anchor).toBeNull();
    const a = parseSponsorConfig(on).anchor;
    expect(a).toMatchObject({ evmChainId: 9800, maxBatch: 50, perClientPerDay: 200 });
    expect(a?.codeHashes).toEqual([`0x${"ab".repeat(32)}`]);
  });

  it("refuses to anchor without a pinned chain, contract release or https RPC", () => {
    const without = (k: string) => {
      const e: Record<string, string> = { ...on };
      delete e[k];
      return e;
    };
    expect(() => parseSponsorConfig(without("CHAIN_ID"))).toThrow(/CHAIN_ID/);
    // in production anchoring needs its own spend ceiling
    expect(() =>
      parseSponsorConfig({ ...on, LIRO_PROFILE: "production", MAX_SPEND_PER_DAY_UQOR: "1000000" }),
    ).toThrow(/ANCHOR_MAX_SPEND_PER_DAY_UQOR/);
    expect(
      parseSponsorConfig({
        ...on,
        LIRO_PROFILE: "production",
        MAX_SPEND_PER_DAY_UQOR: "1000000",
        ANCHOR_MAX_SPEND_PER_DAY_UQOR: "5000000",
      }).anchor?.maxSpendPerDayUqor,
    ).toBe(5_000_000);
    expect(() => parseSponsorConfig(without("ROOMS_CODE_HASHES"))).toThrow(/ROOMS_CODE_HASHES/);
    expect(() => parseSponsorConfig(without("CHAIN_RPC_URLS"))).toThrow(/CHAIN_RPC_URLS/);
    expect(() => parseSponsorConfig({ ...on, ROOMS_ADDRESS: "0x12" })).toThrow(/ROOMS_ADDRESS/);
    expect(() => parseSponsorConfig({ ...on, ROOMS_CODE_HASHES: "0x12" })).toThrow(/64 hex/);
    expect(() =>
      parseSponsorConfig({
        ...on,
        LIRO_PROFILE: "production",
        MAX_SPEND_PER_DAY_UQOR: "1000000",
        CHAIN_RPC_URLS: "http://x.example",
      }),
    ).toThrow(/https/);
    expect(() =>
      parseSponsorConfig({ ...on, CHAIN_RPC_URLS: "https://u:p@rpc.example.eu" }),
    ).toThrow(/credentials/);
  });
});
