import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { AnchorStore } from "../src/anchor.js";
import { parseSponsorConfig } from "../src/config.js";
import { createSponsor } from "../src/sponsor.js";
import { SponsorStore } from "../src/store.js";

describe("/readyz", () => {
  const make = () => {
    const store = new SponsorStore(":memory:");
    const s = createSponsor({
      config: parseSponsorConfig({
        LIRO_PROFILE: "dev",
        ALLOWED_ORIGINS: "https://app.example.eu",
      }),
      chain: { keysOf: async () => ({ pqc: false, kem: false }), allowanceOf: async () => null },
      tx: { grant: async () => ({ txHash: "G" }), revoke: async () => ({ txHash: "R" }) },
      granterAddress: `qor1${"q".repeat(37)}qp`,
      store,
      clock: new ManualClock(1_800_000_000),
      anchor: {
        check: { check: async () => Promise.reject(new Error("unused")) },
        tx: { submit: async () => ({ txHash: "T", block: 1 }), isAnchored: async () => false },
        store: new AnchorStore(":memory:"),
      },
    });
    return { s, store };
  };
  it("answers 204 while the databases answer, and 503 when one is closed", async () => {
    const { s, store } = make();
    expect((await s.app.request("/readyz")).status).toBe(204);
    expect((await s.app.request("/healthz")).status).toBe(204);
    store.close();
    expect((await s.app.request("/readyz")).status).toBe(503);
    expect((await s.app.request("/healthz")).status).toBe(204); // alive is not ready
  });
});
