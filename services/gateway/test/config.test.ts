import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ConfigError, parseConfig } from "../src/config.js";

const prod = {
  LIRO_PROFILE: "production",
  PUBLIC_BASE_URL: "https://gw.example.eu",
  ALLOWED_ORIGINS: "https://app.example.eu",
  MAX_TOTAL_BYTES: "1000000000",
};
const s3 = {
  STORAGE: "s3",
  S3_ENDPOINT: "https://s3.example.eu",
  S3_REGION: "eu-1",
  S3_BUCKET: "b",
  S3_ACCESS_KEY_ID: "a",
  S3_SECRET_ACCESS_KEY: "s",
};

describe("config", () => {
  it("defaults to the production profile and refuses the fs adapter there (fail closed)", () => {
    expect(() => parseConfig({ ...prod, STORAGE: "fs" })).toThrow(
      /refused in the production profile/,
    );
    expect(() => parseConfig({ ...prod })).toThrow(/refused in the production profile/); // STORAGE defaults to fs
    expect(() =>
      parseConfig({ PUBLIC_BASE_URL: "https://gw.example.eu", ALLOWED_ORIGINS: "https://a.eu" }),
    ).toThrow(ConfigError); // no profile = production
  });

  it("accepts fs in dev, in production only with the explicit single-node flag, and s3 in production", () => {
    expect(parseConfig({ LIRO_PROFILE: "dev" }).storage.kind).toBe("fs");
    expect(
      parseConfig({ ...prod, STORAGE: "fs", ALLOW_FS_IN_PRODUCTION: "true" }).storage.kind,
    ).toBe("fs");
    expect(parseConfig({ ...prod, ...s3 }).storage.kind).toBe("s3");
  });

  it("requires https, an origin allow-list and no wildcard in production", () => {
    expect(() => parseConfig({ ...prod, ...s3, PUBLIC_BASE_URL: "http://gw.example.eu" })).toThrow(
      /https/,
    );
    expect(() => parseConfig({ ...prod, ...s3, ALLOWED_ORIGINS: "" })).toThrow(
      /ALLOWED_ORIGINS is required/,
    );
    expect(() => parseConfig({ ...prod, ...s3, ALLOWED_ORIGINS: "https://a.eu/path" })).toThrow(
      /origin only/,
    );
    expect(() => parseConfig({ ...prod, ...s3, ALLOWED_ORIGINS: "*" })).toThrow(ConfigError);
  });

  it("stops on contradictory or malformed values instead of defaulting", () => {
    const dev = { LIRO_PROFILE: "dev" };
    expect(() => parseConfig({ ...dev, STORAGE: "tape" })).toThrow(/STORAGE/);
    expect(() => parseConfig({ ...dev, PORT: "80x" })).toThrow(/PORT/);
    expect(() => parseConfig({ ...dev, PORT: "70000" })).toThrow(/PORT/);
    expect(() => parseConfig({ ...dev, VERIFY_ON_COMPLETE: "yes" })).toThrow(/true/);
    expect(() => parseConfig({ ...dev, DEFAULT_TTL_DAYS: "5" })).toThrow(/DEFAULT_TTL_DAYS/);
    expect(() => parseConfig({ ...dev, LIRO_PROFILE: "staging" })).toThrow(/LIRO_PROFILE/);
    expect(() => parseConfig({ ...dev, STORAGE: "s3" })).toThrow(/S3_ENDPOINT/);
  });

  it("enforces the S3 part-size rules and the 10,000-part ceiling", () => {
    expect(() => parseConfig({ ...prod, ...s3, PART_SIZE: String(1024 * 1024) })).toThrow(
      /PART_SIZE/,
    );
    expect(() => parseConfig({ ...prod, ...s3, PART_SIZE: String(5 * 1024 * 1024 + 1) })).toThrow(
      /multiple of 1 MiB/,
    );
    expect(() =>
      parseConfig({
        ...prod,
        ...s3,
        PART_SIZE: String(5 * 1024 * 1024),
        MAX_BLOB_BYTES: String(60 * 1024 * 1024 * 1024),
      }),
    ).toThrow(/10,000 parts/);
    expect(
      parseConfig({ LIRO_PROFILE: "dev", PART_SIZE: "65536", MAX_BLOB_BYTES: "1000000" }).limits
        .partSize,
    ).toBe(65536);
  });

  it("reads secrets from <NAME>_FILE and refuses both forms at once", () => {
    const dir = mkdtempSync(join(tmpdir(), "liro-cfg-"));
    try {
      const f = join(dir, "key");
      writeFileSync(f, "from-file\n");
      const c = parseConfig({
        ...prod,
        ...s3,
        S3_SECRET_ACCESS_KEY: undefined,
        S3_SECRET_ACCESS_KEY_FILE: f,
      });
      expect(c.storage.kind === "s3" && c.storage.secretAccessKey).toBe("from-file");
      expect(() => parseConfig({ ...prod, ...s3, S3_SECRET_ACCESS_KEY_FILE: f })).toThrow(
        /both set/,
      );
      expect(() =>
        parseConfig({
          ...prod,
          ...s3,
          S3_SECRET_ACCESS_KEY: undefined,
          S3_SECRET_ACCESS_KEY_FILE: join(dir, "nope"),
        }),
      ).toThrow(/not readable/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses unlimited capacity in production unless explicitly allowed [DEP-1]", () => {
    const { MAX_TOTAL_BYTES: _omit, ...noCap } = prod;
    expect(() => parseConfig({ ...noCap, ...s3 })).toThrow(/MAX_TOTAL_BYTES must be set/);
    expect(() => parseConfig({ ...noCap, ...s3, MAX_TOTAL_BYTES: "0" })).toThrow(/MAX_TOTAL_BYTES/);
    expect(
      parseConfig({ ...noCap, ...s3, ALLOW_UNLIMITED_CAPACITY: "true" }).abuse.maxTotalBytes,
    ).toBe(0);
    expect(parseConfig({ ...prod, ...s3 }).abuse.maxTotalBytes).toBe(1_000_000_000);
    expect(parseConfig({ LIRO_PROFILE: "dev" }).abuse.maxTotalBytes).toBe(0); // dev may be unlimited
  });
});
