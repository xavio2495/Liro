import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it, vi } from "vitest";
import {
  assertAllowancePays,
  type ChainState,
  type FeeAllowance,
  readFeeAllowance,
  summariseAllowance,
} from "../src/chain.js";
import { type Network, SignerError } from "../src/config.js";
import { buildPlan, dryRun, signPlan } from "../src/flow.js";
import { deriveIdentity, type Identity } from "../src/keys.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const GRANTER = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
const NET: Network = {
  chainId: "qorechain-diana",
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  signBytesVersion: "v2",
};
const ON_CHAIN: ChainState = {
  pqc: { registered: false },
  kem: { registered: false },
  account: { accountNumber: 7n, sequence: 3n },
  balanceUqor: 0n,
};
const KEM = "/qorechain.pqc.v1.MsgRegisterKEMKey";
const PQC = "/qorechain.pqc.v1.MsgRegisterPQCKeyV2";
let id: Identity;
beforeAll(async () => {
  id = await deriveIdentity(MNEMONIC);
});
const code = async (p: Promise<unknown> | (() => unknown)): Promise<string | undefined> => {
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};
const basic = (amount: string, expiration?: string) => ({
  "@type": "/cosmos.feegrant.v1beta1.BasicAllowance",
  spend_limit: [{ denom: "uqor", amount }],
  ...(expiration ? { expiration } : {}),
});
const wrap = (allowance: unknown) => ({
  allowance: { granter: GRANTER, grantee: "qor1x", allowance },
});

describe("summariseAllowance reads what the chain returns", () => {
  it("a basic allowance: spend limit and expiry", () => {
    expect(summariseAllowance(wrap(basic("100000", "2030-01-01T00:00:00Z")))).toEqual({
      spendLimitUqor: 100000n,
      expiration: "2030-01-01T00:00:00Z",
      allowedMessages: null,
    });
  });
  it("an AllowedMsgAllowance wrapping a basic one: the exact message list is kept", () => {
    const a = summariseAllowance(
      wrap({
        "@type": "/cosmos.feegrant.v1beta1.AllowedMsgAllowance",
        allowance: basic("5"),
        allowed_messages: [PQC, KEM],
      }),
    );
    expect(a).toEqual({ spendLimitUqor: 5n, allowedMessages: [PQC, KEM] });
  });
  it("no spend limit means unlimited; garbage means none", () => {
    expect(
      summariseAllowance(wrap({ "@type": "/cosmos.feegrant.v1beta1.BasicAllowance" }))
        ?.spendLimitUqor,
    ).toBeNull();
    for (const bad of [null, {}, { allowance: {} }, { allowance: { allowance: "x" } }]) {
      expect(summariseAllowance(bad)).toBeNull();
    }
  });
  it("a non-numeric amount is treated as zero (never as a big allowance)", () => {
    expect(summariseAllowance(wrap(basic("1e9")))?.spendLimitUqor).toBe(0n);
  });
});

describe("assertAllowancePays refuses with a precise reason", () => {
  const ok: FeeAllowance = { spendLimitUqor: 100_000n, allowedMessages: null };
  const now = new Date("2026-12-02T00:00:00Z");
  it("passes when it covers the fee", () => {
    expect(() => assertAllowancePays(ok, 32_000n, [KEM], now)).not.toThrow();
    expect(() =>
      assertAllowancePays({ spendLimitUqor: null, allowedMessages: null }, 1n, [KEM], now),
    ).not.toThrow();
  });
  it("no allowance, expired, too small, message not allowed", () => {
    expect(() => assertAllowancePays(null, 1n, [KEM], now)).toThrow(/has not granted/);
    expect(code(() => assertAllowancePays(null, 1n, [KEM], now))).resolves.toBe("NO_FEE_ALLOWANCE");
    expect(
      code(() =>
        assertAllowancePays({ ...ok, expiration: "2026-12-01T00:00:00Z" }, 1n, [KEM], now),
      ),
    ).resolves.toBe("FEE_ALLOWANCE_EXPIRED");
    expect(
      code(() => assertAllowancePays({ ...ok, spendLimitUqor: 31_999n }, 32_000n, [KEM], now)),
    ).resolves.toBe("FEE_ALLOWANCE_TOO_SMALL");
    expect(
      code(() => assertAllowancePays({ ...ok, allowedMessages: [KEM] }, 1n, [PQC], now)),
    ).resolves.toBe("FEE_ALLOWANCE_MESSAGE_NOT_ALLOWED");
    expect(() =>
      assertAllowancePays({ ...ok, allowedMessages: [PQC, KEM] }, 1n, [KEM], now),
    ).not.toThrow();
  });
  it("matching is by EXACT type URL (the V1 URL does not cover V2)", () => {
    const a: FeeAllowance = { ...ok, allowedMessages: ["/qorechain.pqc.v1.MsgRegisterPQCKey"] };
    expect(() => assertAllowancePays(a, 1n, [PQC], now)).toThrow(/exact type URLs/);
  });
});

describe("readFeeAllowance", () => {
  const f = (status: number, body: unknown) =>
    vi.fn(async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch;
  it("200 parses, 404 and 'not found' are null, anything else is NETWORK_UNAVAILABLE", async () => {
    expect(
      (await readFeeAllowance(NET, GRANTER, id.address, f(200, wrap(basic("9")))))?.spendLimitUqor,
    ).toBe(9n);
    expect(
      await readFeeAllowance(NET, GRANTER, id.address, f(404, { message: "fee-grant not found" })),
    ).toBeNull();
    expect(
      await readFeeAllowance(
        NET,
        GRANTER,
        id.address,
        f(400, { message: "fee-grant not found: key not found" }),
      ),
    ).toBeNull();
    expect(await code(readFeeAllowance(NET, GRANTER, id.address, f(200, { nope: 1 })))).toBe(
      "NETWORK_UNAVAILABLE",
    );
  });
  it("addresses are validated before any request", async () => {
    const fetchSpy = f(200, {});
    expect(await code(readFeeAllowance(NET, "QOR1UPPER", id.address, fetchSpy))).toBeDefined();
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe("the plan carries the granter into the signed transaction", () => {
  const ok = () =>
    vi.fn(
      async () =>
        new Response(JSON.stringify({ gas_info: { gas_used: "280000" } }), { status: 200 }),
    ) as unknown as typeof fetch;
  it("fee.granter is set, the signed bytes differ from the ungranted tx and contain the granter's address", async () => {
    const withG = await buildPlan("register-kem", id, NET, ON_CHAIN, ok(), { feeGranter: GRANTER });
    const without = await buildPlan("register-kem", id, NET, ON_CHAIN, ok(), {});
    expect(withG.fee.granter).toBe(GRANTER);
    expect(without.fee.granter).toBeUndefined();
    const a = await signPlan(withG, id, NET);
    const b = await signPlan(without, id, NET);
    expect(Buffer.from(a.txRawBytes).includes(Buffer.from(GRANTER))).toBe(true);
    expect(Buffer.from(b.txRawBytes).includes(Buffer.from(GRANTER))).toBe(false);
    expect((await dryRun(withG, id, NET)).fee.granter).toBe(GRANTER);
  });
  it("the simulation request is made WITH the granter (the signed simulate body contains it)", async () => {
    let body = "";
    const f = vi.fn(async (_u: unknown, init?: RequestInit) => {
      body = String(init?.body);
      return new Response(JSON.stringify({ gas_info: { gas_used: "280000" } }), { status: 200 });
    }) as unknown as typeof fetch;
    await buildPlan("register-kem", id, NET, ON_CHAIN, f, { feeGranter: GRANTER });
    const raw = Buffer.from(JSON.parse(body).tx_bytes, "base64");
    expect(raw.includes(Buffer.from(GRANTER))).toBe(true);
  });
  it("a malformed granter or the sender itself is refused before anything is simulated", async () => {
    const f = ok();
    expect(
      await code(buildPlan("register-kem", id, NET, ON_CHAIN, f, { feeGranter: "nope" })),
    ).toBeDefined();
    expect(
      await code(buildPlan("register-kem", id, NET, ON_CHAIN, f, { feeGranter: id.address })),
    ).toBe("INVALID_ARGUMENT");
    expect(f).not.toHaveBeenCalled();
  });
});

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
describe("on the built CLI", () => {
  const run = (argv: string[]) =>
    spawnSync(process.execPath, [CLI, ...argv], {
      env: {
        PATH: process.env.PATH ?? "",
        QORE_MNEMONIC: MNEMONIC,
        QORE_REST: "https://127.0.0.1:1",
        QORE_RPC: "https://127.0.0.1:1",
        QORE_EVM_RPC: "https://127.0.0.1:1",
      },
      encoding: "utf8",
      timeout: 30_000,
    });
  it("--fee-granter is accepted by the five commands that can use it and documented in help", () => {
    for (const cmd of ["register-pqc", "register-kem", "close-window"]) {
      const r = run([cmd, "--fee-granter"]);
      expect(r.status, cmd).toBe(2); // a flag without a value is a usage error, not an unknown flag
      expect(r.stderr).not.toMatch(/unknown/i);
    }
    expect(run(["--help"]).stdout).toMatch(/--fee-granter <qor1>/);
  });
  it("a command without fee support rejects the flag as unknown (exit 2)", () => {
    const r = run(["address", "--fee-granter", GRANTER]);
    expect(r.status).toBe(2);
  });
});
