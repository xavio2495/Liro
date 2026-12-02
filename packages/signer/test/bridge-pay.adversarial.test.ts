import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { liroEscrowAbi, ESCROW_ORDER_STATE as S } from "@liro/abi";
import { bech32ToHex, generateMnemonic } from "@qorechain/sdk";
import { type Abi, decodeFunctionData, type Hex, keccak256, parseAbi, toHex } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { EscrowContext, EscrowOffer, EscrowOrder } from "../src/bridge/escrow-chain.js";
import type { ChainContext, KeyRoute, RouteCtx } from "../src/bridge/routes.js";
import { createPayRoutes, NATIVE_VALUE_UNMEASURED_NOTE, span } from "../src/bridge/routes-pay.js";
import { SealStore, SignedStore } from "../src/bridge/seal-store.js";
import type { BridgeUi } from "../src/bridge/server.js";
import type { Operation } from "../src/bridge/terminal.js";
import { issueCardV2 } from "../src/card-v2.js";
import { type Network, SignerError } from "../src/config.js";
import type { EvmCallRequest } from "../src/evm-call.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import { encodeKeystoreData } from "../src/keystore/data.js";
import { writeKeystoreFile } from "../src/keystore/file.js";
import { newKeystoreData } from "../src/keystore/handle.js";
import { type KeystoreSession, openKeystoreSession } from "../src/keystore/session.js";
import { checkAccessRequest, openAccessRequest, SEALED_REQUEST_BYTES } from "../src/pay-request.js";

// dev-tester's probes of the paid-access bridge routes (PAY-UI-2). The harness is a copy of bridge-pay.test.ts's fakes.
// ESC-BR-1, -2 and -3 were pinned here as known gaps and now run as normal tests (the pay body changed with the fix).
const PASS = "a long enough passphrase";
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const NOW = new Date("2026-12-02T10:00:00Z");
const root = mkdtempSync(join(tmpdir(), "liro-pay-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

const NET = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  profile: "diana",
} as unknown as Network;
const ESCROW = `0x${"e5".repeat(20)}` as Hex;
const NATIVE = `0x${"00".repeat(20)}` as Hex;
const TOKEN = `0x${"77".repeat(20)}` as Hex;
const OTHER = `0x${"99".repeat(20)}` as Hex;
const OFFER = `0x${"0f".repeat(32)}` as Hex;
const ORDER = `0x${"0d".repeat(32)}` as Hex;
const QOR = 10n ** 18n;
const erc20 = parseAbi(["function approve(address spender, uint256 amount) returns (bool)"]);

const code = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

let ks: KeystoreSession;
let me: Hex;
let owner: Identity;
beforeAll(async () => {
  const dir = join(root, "k");
  mkdirSync(dir);
  const path = join(dir, "keystore.json");
  const data = await newKeystoreData({
    mnemonic: generateMnemonic(256),
    network: "diana",
    sendNetworks: ["diana"],
  });
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  ks = await openKeystoreSession({ path, passphrase: async () => PASS, allowWeakKdf: true });
  me = ks.handle.evmAddress.toLowerCase() as Hex;
  owner = await deriveIdentity(
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
  );
});
afterAll(() => ks.lock());

const offer = (over: Partial<EscrowOffer> = {}): EscrowOffer => ({
  payee: OTHER,
  open: true,
  deliverWindow: 2 * 86_400,
  confirmWindow: 86_400 + 5400,
  disputeWindow: 3 * 86_400,
  token: NATIVE,
  price: 15n * 10n ** 17n,
  arbiter: NATIVE,
  termsHash: `0x${"aa".repeat(32)}`,
  ...over,
});
const order = (over: Partial<EscrowOrder> = {}): EscrowOrder => ({
  payer: OTHER,
  paidAt: 1_000n,
  deliverBy: 2_000_000_000n,
  state: S.PAID,
  amount: 15n * 10n ** 17n,
  deliveredAt: 1_900_000_000n,
  disputedAt: 1_900_000_100n,
  offerIx: 1,
  reqCommit: `0x${"cc".repeat(32)}`,
  ...over,
});

interface World {
  offers: Map<Hex, EscrowOffer>;
  orders: Map<Hex, { order: EscrowOrder; offer: EscrowOffer }>;
  allowed: boolean;
  floor: bigint;
  balance: bigint;
  allowance: bigint;
  credit: bigint;
  symbol: string;
}

function setup(
  over: Partial<World> = {},
  opts: { refuse?: boolean; chain?: ChainContext; send?: (w: World) => void } = {},
) {
  const w: World = {
    offers: new Map([[OFFER, offer()]]),
    orders: new Map(),
    allowed: true,
    floor: 100n * QOR,
    balance: 10n * QOR,
    allowance: 0n,
    credit: 0n,
    symbol: "TST",
    ...over,
  };
  const asked: Operation[] = [];
  const planned: EvmCallRequest[] = [];
  const sent: EvmCallRequest[] = [];
  const unknown = (what: "UNKNOWN_OFFER" | "UNKNOWN_ORDER") => new SignerError(what, "unknown");
  const orderIdOf = (o: Hex, p: Hex, c: Hex) => keccak256(`${o}${p.slice(2)}${c.slice(2)}` as Hex);
  const esc: EscrowContext = {
    address: ESCROW,
    codeHashes: [`0x${"6d".repeat(32)}`],
    maskRanges: [[0, 32]],
    evmChainId: 9800,
    source: "profile",
    verifyIdentity: async () => {},
    views: {
      offer: async (id) => {
        const o = w.offers.get(id);
        if (!o) throw unknown("UNKNOWN_OFFER");
        return o;
      },
      order: async (id) => {
        const o = w.orders.get(id);
        if (!o) throw unknown("UNKNOWN_ORDER");
        return o;
      },
      offerIdOf: async (_p, salt) => keccak256(salt),
      orderIdOf: async (o, p, c) => orderIdOf(o, p, c),
      creditOf: async () => w.credit,
      tokenConfig: async () => ({
        allowed: w.allowed,
        minPrice: 10n ** 12n,
        arbiterFloor: w.floor,
      }),
      nativeQuantum: async () => 10n ** 12n,
      tokenInfo: async () => ({ symbol: w.symbol, decimals: 6 }),
      tokenBalance: async () => w.balance,
      allowance: async () => w.allowance,
      nativeBalance: async () => w.balance,
      codeHashOf: async () => `0x${"44".repeat(32)}`,
    },
  };
  const routes = createPayRoutes({
    sleep: async () => {},
    planCall: (async (req: EvmCallRequest) => {
      planned.push(req);
      return { expectedFeeUqor: 7000n, windowCostUqor: 13000n, window: { ok: true, live: true } };
    }) as never,
    planWindow: (async () => ({})) as never,
    openWindow: (async () => ({ txHash: "W" })) as never,
    sendCall: (async (req: EvmCallRequest) => {
      opts.send?.(w);
      sent.push(req);
      return { txHash: "0xdead", block: "12" };
    }) as never,
  });
  const ctx: RouteCtx = {
    path: "/v2/pay",
    origin: "https://app.example",
    now: () => NOW,
    ks,
    id: ks.handle.identity(),
    ui: {} as BridgeUi,
    sessionId: "s1",
    sessionAlive: () => true,
    seals: new SealStore(),
    signed: new SignedStore(),
    net: () => NET,
    chain: async () => {
      if (!opts.chain) throw new SignerError("NOT_CONFIGURED", "no chain");
      return opts.chain;
    },
    escrow: async () => esc,
    sealResult: (p) => Buffer.from(p).toString("base64url"),
    confirm: async (op) => {
      asked.push({ ...op, origin: "https://app.example" });
      if (opts.refuse) throw new SignerError("CONFIRM_REFUSED", "no");
    },
  };
  const run = (path: string, body: Record<string, unknown>) =>
    (routes[path] as KeyRoute).run(ctx, body) as Promise<Record<string, string>>;
  const text = () => asked.at(-1)?.lines.join("\n") ?? "";
  const call = (i = 0) =>
    decodeFunctionData({ abi: liroEscrowAbi as Abi, data: sent[i]?.data as Hex });
  return { w, routes, ctx, run, asked, planned, sent, text, call, orderIdOf };
}

// a member card of the keystore's own account, and the chain facts it is judged by: `pay` makes the commitment from the card
const account20 = (a: string) =>
  Uint8Array.from(Buffer.from(bech32ToHex(a).replace(/^0x/, ""), "hex"));
const paying = (id: Identity = ks.handle.identity()) => {
  const memberCard = issueCardV2({
    id,
    net: NET,
    state: {
      pqc: { registered: true, publicKey: id.pqc.publicKey },
      kem: { registered: true, publicKey: id.seal.mlkemPublicKey, registeredHeight: 5n },
    },
    seq: 1n,
    now: NOW,
  }).bytes;
  const chain: ChainContext = {
    reader: {
      kemKeyOf: async () => ({ publicKey: id.seal.mlkemPublicKey, registeredHeight: 5n }),
      cardsNotBefore: async () => null,
    } as never,
    keys: { resolve: async () => id.pqc.publicKey, account20 } as never,
    contract: { address: new Uint8Array(20), codeHash: null, pinnedCodeHashes: [] },
    expected: { chainId: "qorechain-diana", evmChainId: 9800, appId: "liro", purpose: "x" },
  };
  return {
    chain,
    body: {
      offerId: OFFER,
      memberCard: Buffer.from(memberCard).toString("base64url"),
      secret: Buffer.alloc(32, 0xcd).toString("base64url"),
    },
  };
};

describe("what the terminal says about a payment", () => {
  // A hostile page chooses what is paid for. It can hand over SOMEBODY ELSE'S card and a secret only the attacker knows, so
  // the terminal has to say whose access the money buys.
  it("ESC-BR-2: pay names the member it is buying access for, loudly when it is another account", async () => {
    const p = paying(owner);
    const s = setup({}, { chain: p.chain });
    await s.run("/v2/pay", p.body);
    expect(s.text()).toContain("!! ANOTHER ACCOUNT");
    expect(s.text()).toContain(owner.address);
  });

  it("ESC-BR-2: a commitment chosen by the page is not accepted at all", async () => {
    const p = paying();
    const s = setup({}, { chain: p.chain });
    await expect(
      s.run("/v2/pay", { offerId: OFFER, reqCommit: "ee".repeat(32) }),
    ).rejects.toThrow();
    await s.run("/v2/pay", { ...p.body, reqCommit: "ee".repeat(32) });
    expect(s.call().args?.[1]).not.toBe(`0x${"ee".repeat(32)}`);
  });

  it("ESC-BR-1: pay shows the offer's terms hash, which is what binds the listing the person read", async () => {
    const p = paying();
    const s = setup({}, { chain: p.chain });
    await s.run("/v2/pay", p.body);
    expect(s.text()).toContain("aa".repeat(32));
  });

  it("the amount, seller and windows come from the escrow, never from the page", async () => {
    const p = paying();
    const s = setup({}, { chain: p.chain });
    await expect(s.run("/v2/pay", { ...p.body, price: "1", seller: me })).resolves.toBeDefined();
    expect(s.text()).toContain("1.5 QOR");
    expect(s.text()).toContain(OTHER);
    expect(s.sent[0]?.value).toBe(15n * 10n ** 17n);
  });

  it("a token's symbol cannot move the cursor or reorder the line, and the token address is always shown", async () => {
    const p = paying();
    const s = setup(
      {
        offers: new Map([[OFFER, offer({ token: TOKEN, price: 2_000_000n })]]),
        allowance: 10n ** 9n,
        balance: 10n ** 9n,
        symbol: "\u202eQOR\u001b[2K\r\nfee 0",
      },
      { chain: p.chain },
    );
    await s.run("/v2/pay", p.body);
    for (const c of ["\u202e", "\u001b", "\r"]) expect(s.text()).not.toContain(c);
    expect(s.text()).toContain(TOKEN);
    expect(s.text()).not.toMatch(/^fee 0/m);
  });
});

describe("a retried call that something else finished", () => {
  it("ESC-BR-3: a decision that never went through is not reported as made when someone else closed the order", async () => {
    let tries = 0;
    const orders = new Map([
      [ORDER, { order: order({ state: S.DISPUTED }), offer: offer({ arbiter: me }) }],
    ]);
    const s = setup(
      { orders },
      {
        send: (w) => {
          tries += 1;
          if (tries === 1) {
            // the node drops the broadcast, and meanwhile the dispute window ends and anyone splits the money
            w.orders.set(ORDER, {
              order: order({ state: S.CLOSED }),
              offer: offer({ arbiter: me }),
            });
            throw new SignerError("NETWORK_UNAVAILABLE", "no answer");
          }
        },
      },
    );
    const out = await s
      .run("/v2/pay/resolve", { orderId: ORDER, toPayerBps: 10_000 })
      .catch((e: unknown) => ({ status: `refused: ${String(e)}` }) as Record<string, string>);
    expect(out.status).toBe("not confirmed");
    expect(out.txHash).toBeUndefined();
  });
});
