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
