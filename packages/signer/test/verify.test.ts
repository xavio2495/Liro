import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { DEFAULT_CODE_HASH, DEFAULT_CONTRACT } from "../src/evm.js";
import { formatReport, verifyEnvelopeFile } from "../src/verify.js";

const NET = {
  chainId: "qorechain-diana",
  rest: "https://r.test",
  rpc: "https://p.test",
  evmRpc: "https://e.test",
};
const ENVELOPE = fileURLToPath(
  new URL("../../../demo-room/doc-83321acf2317eb48-epoch1.envelope", import.meta.url),
);
const OTHER = "0x9C2F20329750c16B215bDc50455d320De2a7Ba1c";

const codeOf = async (fn: () => Promise<unknown>): Promise<string | undefined> => {
  try {
    await fn();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("verify-envelope", () => {
  it("needs an explicit, well-formed pin for any contract but the default", async () => {
    expect(
      await codeOf(() => verifyEnvelopeFile({ net: NET, envelopeFile: ENVELOPE, contract: OTHER })),
    ).toBe("INVALID_ARGUMENT");
    expect(
      await codeOf(() =>
        verifyEnvelopeFile({
          net: NET,
          envelopeFile: ENVELOPE,
          contract: OTHER,
          expectCodeHash: "0x1234",
        }),
      ),
    ).toBe("INVALID_ARGUMENT");
  });

  it("with an empty registry and no record: reports FAILs, never authentic, exit 1, no throw", async () => {
    const out = await verifyEnvelopeFile({
      net: NET,
      envelopeFile: ENVELOPE,
      contract: DEFAULT_CONTRACT,
      reader: { getDocument: async () => null },
      keys: { get: async () => ({}) },
      codeHash: async () => DEFAULT_CODE_HASH,
      nowMs: Date.parse("2026-12-02T00:00:00Z"),
    });
    expect(out.report.ok).toBe(false);
    expect(out.exitCode).toBe(1);
    expect(out.report.checks.find((c) => c.id === "record")?.status).toBe("fail");
    expect(formatReport(out)).toMatch(/NOT VERIFIED/);
  });

  it("a failing code-hash read and a rejecting key reader become FAIL checks, not crashes", async () => {
    const out = await verifyEnvelopeFile({
      net: NET,
      envelopeFile: ENVELOPE,
      contract: DEFAULT_CONTRACT,
      reader: {
        getDocument: async () => {
          throw new Error("rpc down");
        },
      },
      keys: {
        get: async () => {
          throw new Error("rest down");
        },
      },
      codeHash: async () => {
        throw new Error("rate limited");
      },
    });
    expect(out.exitCode).toBe(1);
    expect(out.report.checks.find((c) => c.id === "contract")?.status).toBe("fail");
    expect(out.report.ok).toBe(false);
  });

  it("a wrong code hash fails the contract check", async () => {
    const out = await verifyEnvelopeFile({
      net: NET,
      envelopeFile: ENVELOPE,
      contract: DEFAULT_CONTRACT,
      reader: { getDocument: async () => null },
      keys: { get: async () => ({}) },
      codeHash: async () => `0x${"11".repeat(32)}`,
    });
    expect(out.report.checks.find((c) => c.id === "contract")?.status).toBe("fail");
    expect(out.exitCode).toBe(1);
  });

  it("--doc must equal the manifest's docId", async () => {
    const out = await verifyEnvelopeFile({
      net: NET,
      envelopeFile: ENVELOPE,
      contract: DEFAULT_CONTRACT,
      docId: new Uint8Array(32).fill(7),
      reader: { getDocument: async () => null },
      keys: { get: async () => ({}) },
      codeHash: async () => DEFAULT_CODE_HASH,
    });
    expect(out.report.checks[0]?.id).toBe("doc");
    expect(out.report.checks[0]?.status).toBe("fail");
    expect(out.report.ok).toBe(false);
  });

  it("rejects a max card age above 365 days or not positive", async () => {
    for (const maxAgeMs of [0, -1, 366 * 86_400_000, Number.NaN]) {
      expect(
        await codeOf(() =>
          verifyEnvelopeFile({
            net: NET,
            envelopeFile: ENVELOPE,
            contract: DEFAULT_CONTRACT,
            maxAgeMs,
            reader: { getDocument: async () => null },
            keys: { get: async () => ({}) },
            codeHash: async () => DEFAULT_CODE_HASH,
          }),
        ),
      ).toBe("INVALID_ARGUMENT");
    }
  });
});
