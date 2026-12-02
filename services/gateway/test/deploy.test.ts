import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseConfig } from "../src/config.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "deploy");
const example = readFileSync(join(root, ".env.example"), "utf8");

const vars = (text: string, commented: boolean): Record<string, string> =>
  Object.fromEntries(
    text
      .split("\n")
      .map((l) => (commented ? /^#\s*([A-Z0-9_]+)=(.*)$/.exec(l) : /^([A-Z0-9_]+)=(.*)$/.exec(l)))
      .filter((m): m is RegExpExecArray => m !== null)
      .map((m) => [m[1] as string, m[2] as string]),
  );

describe("deploy/.env.example", () => {
  it("is a valid production configuration (single-node flag aside), so it cannot rot", () => {
    const env = { ...vars(example, false), ALLOW_FS_IN_PRODUCTION: "true" };
    const c = parseConfig(env);
    expect(c.profile).toBe("production");
    expect(c.abuse.powBits).toBe(16);
    expect(c.trustedCidrs).toHaveLength(1);
    expect(c.limits.partSize).toBe(16 * 1024 * 1024);
  });

  it("only names variables the gateway reads", () => {
    const src = readFileSync(join(root, "..", "services", "gateway", "src", "config.ts"), "utf8");
    const names = Object.keys({ ...vars(example, false), ...vars(example, true) });
    const outside = new Set(["GATEWAY_HOST"]); // read by Caddy, not by the gateway
    for (const n of names) {
      if (outside.has(n)) continue;
      expect(src.includes(`"${n}"`) || src.includes(`"${n.replace(/_FILE$/, "")}"`), n).toBe(true);
    }
  });

  it("documents the S3 variant with values that parse", () => {
    const c = vars(example, true);
    const env = {
      ...vars(example, false),
      ...c,
      STORAGE: "s3",
      CHAIN_RPC_URLS: "https://rpc.example.org",
      ROOMS_ADDRESS: `0x${"1".repeat(40)}`,
      CHAIN_ID: "9800",
      ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
      S3_ENDPOINT: "https://acct.eu.r2.cloudflarestorage.com",
      S3_ACCESS_KEY_ID: "a",
      S3_SECRET_ACCESS_KEY: "b",
      RELAY_WEBHOOK_URL: "https://relay.example.eu/v1/internal/events",
      RELAY_WEBHOOK_SECRET: "x".repeat(40),
    };
    expect(parseConfig(env).storage.kind).toBe("s3");
  });

  it("the compose file never publishes the metrics port or sets a secret inline", () => {
    const compose = readFileSync(join(root, "compose.selfhost.yml"), "utf8");
    expect(compose).not.toMatch(/ports:[^\n]*9464/);
    expect(compose).toContain("read_only: true");
    expect(compose).toContain("cap_drop: [ALL]");
    expect(compose).toContain("mem_limit");
    expect(compose).toContain("pids_limit");
    expect(compose).not.toContain("172.16.0.0/12"); // only the proxy address is trusted
    expect(compose).not.toMatch(/SECRET[A-Z_]*:\s*["']?[A-Za-z0-9]{16,}/);
  });
});
