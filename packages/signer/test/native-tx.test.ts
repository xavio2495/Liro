import { beforeAll, describe, expect, it, vi } from "vitest";
import type { ChainState } from "../src/chain.js";
import { type Network, SignerError } from "../src/config.js";
import { exactHybridGas } from "../src/flow.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import type { KeyHandle } from "../src/keystore/handle.js";
import {
  broadcastNative,
  MAX_NATIVE_MESSAGES,
  type NativeTxRequest,
  planNativeTx,
} from "../src/native.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NET: Network = {
  chainId: "qorechain-diana",
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  signBytesVersion: "v2",
  profile: "diana",
};
const SEND = "/cosmos.bank.v1beta1.MsgSend";
const OTHER = "/cosmos.staking.v1beta1.MsgDelegate";
const TO = "qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94";
let id: Identity;
let handle: KeyHandle;
let canSend = true;
const state = (over: Partial<ChainState> = {}): ChainState => ({
  pqc: { registered: true, publicKey: id.pqc.publicKey },
  kem: { registered: false },
  account: { accountNumber: 7n, sequence: 3n },
  balanceUqor: 5_000_000n,
  ...over,
});
const msg = (typeUrl = SEND) => ({
  typeUrl,
  value: { fromAddress: id.address, toAddress: TO, amount: [{ denom: "uqor", amount: "1" }] },
});
const req = (over: Partial<NativeTxRequest> = {}): NativeTxRequest => ({
  net: NET,
  handle,
  messages: [msg()],
  allowedTypeUrls: [SEND],
  ...over,
});
const simulate = (gas: string) =>
  vi.fn(
    async () => new Response(JSON.stringify({ gas_info: { gas_used: gas } }), { status: 200 }),
  ) as unknown as typeof fetch;
const deps = (gas = "190000", st: ChainState | null = null) => ({
  readChainState: async () => st ?? state(),
  fetch: simulate(gas),
  sleep: async () => {},
});
const code = async (p: Promise<unknown>): Promise<string | undefined> => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

beforeAll(async () => {
  id = await deriveIdentity(MNEMONIC);
  handle = { identity: () => id, canSendOn: () => canSend } as unknown as KeyHandle;
});

describe("planNativeTx", () => {
  it("plans the caller's messages with the simulated gas (x1.02 + 2000) and sends nothing", async () => {
    const d = deps("190000");
    const plan = await planNativeTx(req(), d);
    expect(plan.step).toBe("native");
    expect(plan.signMode).toBe("hybrid");
    expect(plan.gas).toBe(exactHybridGas(190_000n));
    expect(plan.gasSource).toBe("simulated");
    expect(plan.messages).toHaveLength(1);
    expect(plan.messages[0]?.typeUrl).toBe(SEND);
    expect(d.fetch).toHaveBeenCalledTimes(1); // the simulation, nothing else
  });

  it("carries a fee granter into the fee", async () => {
    const plan = await planNativeTx(
      req({ feeGranter: "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt" }),
      deps(),
    );
    expect(plan.fee.granter).toBe("qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt");
  });

  it("refuses, before anything is read or signed, a message type the service did not declare", async () => {
    const d = deps();
    const read = vi.fn(d.readChainState);
    expect(
      await code(
        planNativeTx(req({ messages: [msg(), msg(OTHER)] }), { ...d, readChainState: read }),
      ),
    ).toBe("MESSAGE_TYPE_NOT_ALLOWED");
    expect(read).not.toHaveBeenCalled();
    expect(d.fetch).not.toHaveBeenCalled();
  });

  it("needs a non-empty allow-list, 1 to 16 messages, and an account with its own ML-DSA key", async () => {
    expect(await code(planNativeTx(req({ allowedTypeUrls: [] }), deps()))).toBe("INVALID_ARGUMENT");
    expect(await code(planNativeTx(req({ messages: [] }), deps()))).toBe("INVALID_ARGUMENT");
    expect(
      await code(
        planNativeTx(
          req({ messages: Array.from({ length: MAX_NATIVE_MESSAGES + 1 }, () => msg()) }),
          deps(),
        ),
      ),
    ).toBe("INVALID_ARGUMENT");
    expect(
      await code(planNativeTx(req(), deps("190000", state({ pqc: { registered: false } })))),
    ).toBe("ORDER_NEEDS_PQC_KEY");
  });

  it("an implausible simulated gas (a stub or a lying node) is refused, not used to size a fee", async () => {
    expect(await code(planNativeTx(req(), deps("21000")))).toBe("SIMULATION_IMPLAUSIBLE");
    expect(await code(planNativeTx(req(), deps("1000001")))).toBe("SIMULATION_IMPLAUSIBLE");
  });
});

describe("broadcastNative", () => {
  it("never broadcasts a plan the node's simulation refused", async () => {
    const refused = vi.fn(
      async () =>
        new Response(JSON.stringify({ code: 2, message: "unauthorized: bad signature" }), {
          status: 400,
        }),
    ) as unknown as typeof fetch;
    const plan = await planNativeTx(req(), {
      readChainState: async () => state(),
      fetch: refused,
      sleep: async () => {},
    });
    expect(plan.simulation.status).toBe("refused");
    expect(await code(broadcastNative(req(), plan))).toBe("TX_WOULD_FAIL");
  });

  it("refuses a handle that may not send on this network, and a plan that is not this request's", async () => {
    const plan = await planNativeTx(req(), deps());
    canSend = false;
    expect(await code(broadcastNative(req(), plan))).toBe("SEND_NOT_ALLOWED");
    canSend = true;
    expect(await code(broadcastNative(req({ messages: [msg(), msg()] }), plan))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(await code(broadcastNative(req({ messages: [msg(OTHER)] }), plan))).toBe(
      "MESSAGE_TYPE_NOT_ALLOWED",
    );
  });
});
