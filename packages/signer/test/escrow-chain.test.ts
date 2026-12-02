import { describe, expect, it } from "vitest";
import { resolveEscrow } from "../src/bridge/escrow-chain.js";
import { SignerError } from "../src/config.js";

const HASH = `0x${"ab".repeat(32)}`;
const ADDR = `0x${"e5".repeat(20)}`;
const env = (over: Record<string, string> = {}) => ({ ...over }) as NodeJS.ProcessEnv;
const code = (f: () => unknown): string | undefined => {
  try {
    f();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};
const LOCAL = { profile: "diana", evmChainId: 31337 } as const;
const DIANA = { profile: "diana", evmChainId: 9800 } as const;

describe("resolveEscrow", () => {
  it("is undefined while the profile pins no escrow: the routes then say payments are not available", () => {
    expect(resolveEscrow(DIANA, { env: env() })).toBeUndefined();
    expect(resolveEscrow(DIANA, { dev: true, env: env() })).toBeUndefined();
  });

  it("takes the development override only with --dev, on a chain that is not QoreChain's, with its code hashes", () => {
    const e = env({
      LIRO_ESCROW_ADDRESS: ADDR.toUpperCase().replace("0X", "0x"),
      LIRO_ESCROW_CODEHASHES: HASH,
    });
    const t = resolveEscrow(LOCAL, { dev: true, env: e });
    expect(t).toMatchObject({
      address: ADDR,
      codeHashes: [HASH],
      source: "dev-override",
      evmChainId: 31337,
    });
    expect(t?.maskRanges.length).toBeGreaterThan(0); // the masked code check is on for the override too
  });

  it("refuses the override without --dev, and on 9800 and 9801 even with it: an environment variable never points a payment at another contract on a real network", () => {
    const e = env({ LIRO_ESCROW_ADDRESS: ADDR, LIRO_ESCROW_CODEHASHES: HASH });
    expect(code(() => resolveEscrow(LOCAL, { env: e }))).toBe("ESCROW_OVERRIDE_REFUSED");
    expect(code(() => resolveEscrow(DIANA, { dev: true, env: e }))).toBe("ESCROW_OVERRIDE_REFUSED");
    expect(
      code(() => resolveEscrow({ profile: "vladi", evmChainId: 9801 }, { dev: true, env: e })),
    ).toBe("ESCROW_OVERRIDE_REFUSED");
  });

  it("never skips the code check: an override without valid hashes, or with a bad address, is refused", () => {
    const run = (e: Record<string, string>) =>
      code(() => resolveEscrow(LOCAL, { dev: true, env: env(e) }));
    expect(run({ LIRO_ESCROW_ADDRESS: ADDR })).toBe("INVALID_ARGUMENT");
    expect(run({ LIRO_ESCROW_ADDRESS: ADDR, LIRO_ESCROW_CODEHASHES: "0x12" })).toBe(
      "INVALID_ARGUMENT",
    );
    expect(run({ LIRO_ESCROW_ADDRESS: "0x12", LIRO_ESCROW_CODEHASHES: HASH })).toBe(
      "INVALID_ARGUMENT",
    );
  });
});
