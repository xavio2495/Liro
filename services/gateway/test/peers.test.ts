import { afterEach, describe, expect, it } from "vitest";
import { type Harness, makeHarness } from "./support/harness.js";

const live: Harness[] = [];
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});

describe("learning a host's proxy range (LOG_PEERS)", () => {
  it("logs the socket peer, X-Forwarded-For and the resolved client of the first N requests only", async () => {
    const lines: Record<string, unknown>[] = [];
    const h = makeHarness({
      env: { LOG_PEERS: "2", TRUSTED_PROXIES: "198.51.100.0/24" },
      overrides: { log: (e, f) => void lines.push({ e, ...f }) },
    });
    live.push(h);
    for (let i = 0; i < 4; i++)
      await h.call("GET", "/v1/config", {
        headers: { "x-forwarded-for": "203.0.113.7, 198.51.100.9" },
      });
    const peers = lines.filter((l) => l.e === "peer");
    expect(peers).toHaveLength(2);
    expect(peers[0]).toMatchObject({
      peer: "198.51.100.1",
      xff: "203.0.113.7, 198.51.100.9",
      client: "203.0.113.7",
    });
  });

  it("logs nothing by default", async () => {
    const lines: string[] = [];
    const h = makeHarness({ overrides: { log: (e) => void lines.push(e) } });
    live.push(h);
    await h.call("GET", "/v1/config");
    expect(lines).not.toContain("peer");
  });
});
