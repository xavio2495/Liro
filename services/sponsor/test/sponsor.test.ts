import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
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
