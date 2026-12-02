import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseRelayConfig } from "../../relay/src/config.js";
import { parseSponsorConfig } from "../../sponsor/src/config.js";
import { parseIndexerConfig } from "../src/config.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "deploy");
const example = readFileSync(join(root, ".env.services.example"), "utf8");
const vars = (commented: boolean): Record<string, string> =>
  Object.fromEntries(
    example
      .split("\n")
      .map((l) => (commented ? /^#\s*([A-Z0-9_]+)=(.*)$/.exec(l) : /^([A-Z0-9_]+)=(.*)$/.exec(l)))
      .filter((m): m is RegExpExecArray => m !== null)
      .map((m) => [m[1] as string, m[2] as string]),
  );

describe("deploy/.env.services.example", () => {
  const env = vars(false);
  it("is a valid production configuration for the indexer", () => {
    const c = parseIndexerConfig(env);
    expect(c.profile).toBe("production");
    expect(c.chain.evmChainId).toBe(9800);
    expect(parseIndexerConfig({ ...env, ...vars(true) }).watch?.rooms).toBe("all");
  });
  it("is a valid production configuration for the sponsor (anchoring on, both spend ceilings set)", () => {
    const c = parseSponsorConfig({ ...env, TRUSTED_PROXIES: "172.28.0.2/32" });
    expect(c.anchor?.maxSpendPerDayUqor).toBe(20_000_000);
    expect(c.onboard.maxSpendPerDayUqor).toBe(20_000_000);
  });
  it("is a valid production configuration for the relay (with the file mailer flag the compose file sets)", () => {
    const c = parseRelayConfig({
      ...env,
      ALLOW_FILE_MAILER: "true",
      RELAY_SECRET: "x".repeat(40),
      TRUSTED_PROXIES: "172.28.0.2/32",
    });
    expect(c.profile).toBe("production");
    expect(c.requireAnchoredLinks).toBe(true);
  });
  it("the services compose file publishes no port, names only secret files, and hardens every service", () => {
    const compose = readFileSync(join(root, "compose.services.yml"), "utf8");
    expect(compose).not.toMatch(/^\s+ports:/m);
    expect(compose).not.toMatch(/SECRET[A-Z_]*:\s*["']?[A-Za-z0-9]{16,}/);
    for (const needle of [
      "read_only: true",
      "cap_drop: [ALL]",
      "no-new-privileges",
      "mem_limit",
      "pids_limit",
    ]) {
      expect(compose).toContain(needle);
    }
    expect((compose.match(/mem_limit:/g) ?? []).length).toBe(3);
    expect(compose).not.toContain("172.16.0.0/12");
  });
  it("the Caddy example never proxies a metrics port or the relay's internal route", () => {
    const caddy = readFileSync(join(root, "Caddyfile.services"), "utf8");
    expect(caddy).not.toMatch(/946\d/);
    expect(caddy).toContain("respond @internal 404");
  });
});
