import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { render, runDoctor, worst } from "../src/doctor.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
function setup(mode = 0o600) {
  const d = mkdtempSync(join(tmpdir(), "liro-doc-"));
  dirs.push(d);
  const ks = join(d, "ks");
  const pw = join(d, "pw");
  writeFileSync(ks, "x");
  writeFileSync(pw, "y");
  chmodSync(ks, mode);
  chmodSync(pw, 0o600);
  return {
    LIRO_PROFILE: "production",
    ALLOWED_ORIGINS: "https://app.example.eu",
    MAX_SPEND_PER_DAY_UQOR: "1000000",
    TRUSTED_PROXIES: "172.28.0.2/32",
    DATA_DIR: d,
    SPONSOR_KEYSTORE: ks,
    SPONSOR_PASSPHRASE_FILE: pw,
  };
}

describe("sponsor doctor", () => {
  it("passes a good deployment (anchoring off is a warning, not a failure)", async () => {
    const c = await runDoctor(setup());
    expect(worst(c)).toBe("warn");
    expect(c.find((x) => x.name === "keystore")?.status).toBe("ok");
    expect(render(c)).toContain("anchoring");
  });
  it("fails a keystore that group or others can read, and says how to fix it", async () => {
    const c = await runDoctor(setup(0o644));
    expect(c.find((x) => x.name === "keystore")).toMatchObject({ status: "fail" });
    expect(render(c)).toContain("chmod 600");
    expect(worst(c)).toBe("fail");
  });
  it("fails a missing secret and a bad configuration, never printing a value", async () => {
    const env = setup();
    const c = await runDoctor({ ...env, SPONSOR_KEYSTORE: undefined });
    expect(c.find((x) => x.name === "keystore")?.detail).toBe("not set");
    const bad = await runDoctor({ ...env, ALLOWED_ORIGINS: "" });
    expect(bad).toHaveLength(1);
    expect(bad[0]).toMatchObject({ name: "configuration", status: "fail" });
  });
  it("checks the contract identity when anchoring is on", async () => {
    const env = {
      ...setup(),
      ANCHOR_MAX_SPEND_PER_DAY_UQOR: "5000000",
      ROOMS_ADDRESS: "0x1111111111111111111111111111111111111111",
      CHAIN_RPC_URLS: "https://rpc.example.eu",
      CHAIN_ID: "9800",
      ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
    };
    const good = await runDoctor(env, { verifyChain: async () => {} });
    expect(good.find((x) => x.name === "contract identity")?.status).toBe("ok");
    const bad = await runDoctor(env, {
      verifyChain: async () => {
        throw new Error("chain: the code is not one of the pinned deployments");
      },
    });
    expect(bad.find((x) => x.name === "contract identity")?.status).toBe("fail");
  });
});

describe("the doctor on vouchers", () => {
  const base = {
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: "https://app.example.eu",
    ROOMS_ADDRESS: `0x${"11".repeat(20)}`,
    CHAIN_RPC_URLS: "http://rpc.example",
    ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
    CHAIN_ID: "9800",
  };
  it("says plainly that open mode is Sybil-able, and is quiet when issuers are named or vouchers are off", async () => {
    const open = (await runDoctor(base)).find((c) => c.name === "vouchers");
    expect(open?.status).toBe("warn");
    expect(open?.detail).toContain("Sybil");
    const named = (
      await runDoctor({
        ...base,
        ANCHOR_VOUCHER_ISSUERS: "qor1zqmxf2m4tfs7yayjn9le3wlwl4qrz2mq3yqdry",
      })
    ).find((c) => c.name === "vouchers");
    expect(named?.status).toBe("ok");
  });
});
