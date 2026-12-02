import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { PROFILES } from "../../envelope/src/profiles.js";
import { checkpointFreshness } from "../src/index.js";

const DAY = 86_400_000;
const pin = Date.parse(PROFILES.diana.lightClient?.checkpoint.time ?? "");

describe("how old a pinned checkpoint may be", () => {
  it("is ok inside the warning age, warns past 7 days, and is stale past 10", () => {
    const at = (days: number) =>
      checkpointFreshness(PROFILES, pin + days * DAY).find((a) => a.network === "diana");
    expect(at(1)?.status).toBe("ok");
    expect(at(7)?.status).toBe("ok");
    expect(at(7.01)?.status).toBe("warn");
    expect(at(10)?.status).toBe("warn");
    expect(at(10.01)?.status).toBe("stale");
    expect(at(13)?.status).toBe("stale");
  });

  it("covers every profile that has a pin", () => {
    expect(
      checkpointFreshness(PROFILES, pin)
        .map((a) => a.network)
        .sort(),
    ).toEqual(["diana", "vladi"]);
  });

  it("refuses limits that would let a release ship an unusable pin", () => {
    expect(() => checkpointFreshness(PROFILES, pin, { failDays: 14 })).toThrow(RangeError);
    expect(() => checkpointFreshness(PROFILES, pin, { warnDays: 8, failDays: 7 })).toThrow(
      RangeError,
    );
  });

  it("skips a profile with no pin", () => {
    expect(checkpointFreshness({ x: { lightClient: null } }, pin)).toEqual([]);
  });
});

describe("the CI script", () => {
  const here = dirname(fileURLToPath(import.meta.url));
  const script = join(here, "..", "scripts", "check-checkpoints.mjs");
  const run = (iso: string) =>
    spawnSync(process.execPath, [script, "--now", iso], { encoding: "utf8" });
  const iso = (days: number) => new Date(pin + days * DAY).toISOString();

  it("exits 0 for a fresh pin, 2 with a warning annotation, 1 with an error annotation", () => {
    // the script reads the built packages: skip the process checks when they are not built
    const built = spawnSync(process.execPath, [script, "--now", iso(1)], { encoding: "utf8" });
    if (built.status === null || /ERR_MODULE_NOT_FOUND/.test(built.stderr)) {
      throw new Error(
        "build the packages first: the script needs packages/envelope/dist and packages/lightproof/dist",
      );
    }
    expect(run(iso(1)).status).toBe(0);
    const warn = run(iso(8));
    expect(warn.status).toBe(2);
    expect(warn.stdout).toMatch(/::warning::checkpoint of diana/);
    const stale = run(iso(11));
    expect(stale.status).toBe(1);
    expect(stale.stdout).toMatch(/::error::checkpoint of diana/);
    expect(stale.stdout).toMatch(/--compare/);
  });
});
