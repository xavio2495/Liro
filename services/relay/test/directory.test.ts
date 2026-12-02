import { toBech32 } from "@cosmjs/encoding";
import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { parseRelayConfig } from "../src/config.js";
import { type AccountKeys, assertAddress } from "../src/directory.js";
import { MemoryMailer } from "../src/mail.js";
import { createRelay } from "../src/relay.js";
import { RelayStore } from "../src/store.js";

const ADDR = toBech32("qor", new Uint8Array(20).fill(7));
const mk = (keys?: AccountKeys) => {
  const config = parseRelayConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: "https://app.example.eu",
    GATEWAY_WEBHOOK_SECRET: "w".repeat(40),
  });
  const store = new RelayStore(":memory:");
  const r = createRelay(config, {
    clock: new ManualClock(1_800_000_000),
    mailer: new MemoryMailer(),
    store,
    accountKeys: keys,
    peerAddress: () => "198.51.100.1",
  });
  const call = (method: string, path: string, body?: unknown) =>
    r.app.fetch(
      new Request(`http://relay.test${path}`, {
        method,
        headers: body === undefined ? {} : { "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
  return { call, store };
};

describe("card directory", () => {
  it("answers 404 for an address with no card, the same for any valid address", async () => {
    const { call, store } = mk();
    const res = await call("GET", `/v1/directory/${ADDR}`);
    expect(res.status).toBe(404);
    store.close();
  });

  it("refuses an address that is not a valid lowercase qor1 address before any lookup", async () => {
    const { call, store } = mk();
    for (const bad of [
      "xyz",
      ADDR.toUpperCase(),
      `${ADDR}x`,
      toBech32("cosmos", new Uint8Array(20)),
    ]) {
      expect((await call("GET", `/v1/directory/${encodeURIComponent(bad)}`)).status, bad).toBe(400);
    }
    expect(() => assertAddress(ADDR)).not.toThrow();
    store.close();
  });

  it("does not publish without a way to check the card against the chain", async () => {
    const { call, store } = mk();
    const res = await call("PUT", `/v1/directory/${ADDR}`, { cardV2: "AAAA" });
    expect(res.status).toBe(503);
    store.close();
  });

  it("refuses malformed bodies and cards that are not canonical, before the chain is asked", async () => {
    let asked = 0;
    const { call, store } = mk({
      accountKey: async () => {
        asked++;
        return null;
      },
    });
    for (const body of [
      {},
      { cardV2: 5 },
      { cardV2: "not base64url!" },
      { cardV2: "AAAA", extra: 1 },
      { cardV2: "AAAA", rotationCerts: Array(9).fill("AAAA") },
      { cardV2: "AAAA" }, // decodes as bytes, but is not a card
    ]) {
      expect((await call("PUT", `/v1/directory/${ADDR}`, body)).status, JSON.stringify(body)).toBe(
        400,
      );
    }
    expect(asked).toBe(0);
    store.close();
  });
});
