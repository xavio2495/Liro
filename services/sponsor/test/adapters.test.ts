import { AllowedMsgAllowance, BasicAllowance } from "cosmjs-types/cosmos/feegrant/v1beta1/feegrant";
import { describe, expect, it } from "vitest";
import {
  grantMessage,
  MSG_GRANT_ALLOWANCE,
  MSG_REVOKE_ALLOWANCE,
  revokeMessage,
  SignerChainPort,
  type SignerLib,
  SignerTxPort,
  SPONSOR_NATIVE_TYPE_URLS,
  SponsorTxError,
} from "../src/adapters.js";

const GRANTER = "qor1granter";
const USER = "qor1user";
const OPEN = "/qorechain.evmwindow.v1.MsgOpenEVMWindow";

function fakeLib(over: Partial<SignerLib> = {}) {
  const calls: { plan: unknown[]; broadcast: unknown[] } = { plan: [], broadcast: [] };
  const lib: SignerLib = {
    async planNativeTx(req) {
      calls.plan.push(req);
      return { simulation: { status: "ok" } };
    },
    async broadcastNative(req, plan) {
      calls.broadcast.push({ req, plan });
      return { txHash: "AB12", code: 0 };
    },
    async readFeeAllowance() {
      return null;
    },
    async readKeyState() {
      return { pqc: { registered: true }, kem: { registered: false } };
    },
    ...over,
  };
  return { lib, calls };
}

describe("grant and revoke messages", () => {
  it("a restricted grant wraps a bounded BasicAllowance in an AllowedMsgAllowance with the exact type URLs", () => {
    const m = grantMessage(GRANTER, {
      address: USER,
      spendLimitUqor: 100_000,
      expiresAt: 1_800_000_000,
      allowedMsgs: ["/a.B", OPEN],
    });
    expect(m.typeUrl).toBe(MSG_GRANT_ALLOWANCE);
    const v = m.value as {
      granter: string;
      grantee: string;
      allowance: { typeUrl: string; value: Uint8Array };
    };
    expect(v.granter).toBe(GRANTER);
    expect(v.grantee).toBe(USER);
    expect(v.allowance.typeUrl).toBe("/cosmos.feegrant.v1beta1.AllowedMsgAllowance");
    const outer = AllowedMsgAllowance.decode(v.allowance.value);
    expect(outer.allowedMessages).toEqual(["/a.B", OPEN]);
    expect(outer.allowance?.typeUrl).toBe("/cosmos.feegrant.v1beta1.BasicAllowance");
    const basic = BasicAllowance.decode(outer.allowance?.value ?? new Uint8Array());
    expect(basic.spendLimit).toEqual([{ denom: "uqor", amount: "100000" }]);
    expect(basic.expiration?.seconds).toBe(1_800_000_000n);
  });

  it("without message types it is a plain BasicAllowance", () => {
    const m = grantMessage(GRANTER, {
      address: USER,
      spendLimitUqor: 5,
      expiresAt: 10,
      allowedMsgs: [],
    });
    const v = m.value as { allowance: { typeUrl: string } };
    expect(v.allowance.typeUrl).toBe("/cosmos.feegrant.v1beta1.BasicAllowance");
  });

  it("a revoke names the granter and the grantee", () => {
    expect(revokeMessage(GRANTER, USER)).toEqual({
      typeUrl: MSG_REVOKE_ALLOWANCE,
      value: { granter: GRANTER, grantee: USER },
    });
  });
});

describe("SignerTxPort", () => {
  const opts = (lib: SignerLib) => ({
    lib,
    net: { n: 1 },
    key: { address: GRANTER },
    granter: GRANTER,
  });
  const req = { address: USER, spendLimitUqor: 100_000, expiresAt: 2_000_000_000, allowedMsgs: [] };

  it("plans, then broadcasts, declaring only the two feegrant message types", async () => {
    const { lib, calls } = fakeLib();
    const r = await new SignerTxPort(opts(lib)).grant(req);
    expect(r).toEqual({ txHash: "AB12" });
    expect(calls.plan).toHaveLength(1);
    expect(calls.broadcast).toHaveLength(1);
    expect((calls.plan[0] as { allowedTypeUrls: string[] }).allowedTypeUrls).toEqual([
      ...SPONSOR_NATIVE_TYPE_URLS,
    ]);
    const rev = await new SignerTxPort(opts(lib)).revoke(USER);
    expect(rev.txHash).toBe("AB12");
  });

  it("never broadcasts a transaction the node's simulation refused", async () => {
    const { lib, calls } = fakeLib({
      async planNativeTx() {
        return { simulation: { status: "refused", message: "fee-grant already exists" } };
      },
    });
    await expect(new SignerTxPort(opts(lib)).grant(req)).rejects.toThrow(/already exists/);
    expect(calls.broadcast).toHaveLength(0);
  });

  it("turns a non-zero chain code into an error", async () => {
    const { lib } = fakeLib({
      async broadcastNative() {
        return { txHash: "X", code: 5 };
      },
    });
    await expect(new SignerTxPort(opts(lib)).revoke(USER)).rejects.toMatchObject({
      code: "TX_FAILED",
    });
  });

  it("refuses to start with a key that is not the configured sponsor account", () => {
    const { lib } = fakeLib();
    expect(
      () => new SignerTxPort({ lib, net: {}, key: { address: "qor1other" }, granter: GRANTER }),
    ).toThrow(SponsorTxError);
  });
});

describe("SignerChainPort", () => {
  it("maps key registration and allowance state", async () => {
    const { lib } = fakeLib({
      async readFeeAllowance(_n, granter, grantee) {
        expect([granter, grantee]).toEqual([GRANTER, USER]);
        return { spendLimitUqor: 42n, expiration: "2030-01-01T00:00:00Z", allowedMessages: null };
      },
    });
    const p = new SignerChainPort({ lib, net: {}, granter: GRANTER });
    expect(await p.keysOf(USER)).toEqual({ pqc: true, kem: false });
    expect(await p.allowanceOf(USER)).toEqual({
      expiresAt: Date.parse("2030-01-01T00:00:00Z") / 1000,
      remainingUqor: 42,
    });
  });

  it("no allowance is null", async () => {
    const { lib } = fakeLib();
    expect(
      await new SignerChainPort({ lib, net: {}, granter: GRANTER }).allowanceOf(USER),
    ).toBeNull();
  });
});
