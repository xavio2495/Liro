import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { liroEscrowAbi, ESCROW_ORDER_STATE as S } from "@liro/abi";
import { v2 } from "@liro/envelope";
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
import {
  checkAccessRequest,
  openAccessRequest,
  reqCommit,
  SEALED_REQUEST_BYTES,
} from "../src/pay-request.js";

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

function setup(over: Partial<World> = {}, opts: { refuse?: boolean; chain?: ChainContext } = {}) {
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

const card = (id: Identity, seq: bigint) =>
  issueCardV2({
    id,
    net: NET,
    state: {
      pqc: { registered: true, publicKey: id.pqc.publicKey },
      kem: { registered: true, publicKey: id.seal.mlkemPublicKey, registeredHeight: 5n },
    },
    seq,
    now: NOW,
  }).bytes;
const account20 = (a: string) =>
  Uint8Array.from(Buffer.from(bech32ToHex(a).replace(/^0x/, ""), "hex"));
/** the chain facts a card is judged by, for the keystore's account and the seller's */
const rooms = (): ChainContext => {
  const people = () => [ks.handle.identity(), owner];
  return {
    reader: {
      kemKeyOf: async (a: Uint8Array) => {
        const p = people().find((x) => Buffer.from(account20(x.address)).equals(Buffer.from(a)));
        return p && { publicKey: p.seal.mlkemPublicKey, registeredHeight: 5n };
      },
      cardsNotBefore: async () => null,
    } as never,
    keys: {
      resolve: async (ref: { account?: string }) =>
        people().find((x) => x.address === ref.account)?.pqc.publicKey ?? null,
      account20,
    } as never,
    contract: { address: new Uint8Array(20), codeHash: null, pinnedCodeHashes: [] },
    expected: {
      chainId: "qorechain-diana",
      evmChainId: 9800,
      appId: "liro",
      purpose: "dataroom/doc",
    },
  };
};
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const SECRET = new Uint8Array(32).fill(0xcd);
/** a payment for `who` (the keystore's own account unless said otherwise) */
const payBody = (who: Identity = ks.handle.identity()) => {
  const memberCard = card(who, 1n);
  return {
    body: { offerId: OFFER, memberCard: b64(memberCard), secret: b64(SECRET) },
    commit: toHex(reqCommit(bytesOf(OFFER), v2.cardV2Hash(memberCard), SECRET)),
  };
};
const bytesOf = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));
const payer = (w: Partial<World> = {}, o: { refuse?: boolean } = {}) =>
  setup(w, { ...o, chain: rooms() });

describe("span", () => {
  it("says a window exactly and never rounds it up", () => {
    expect(span(86_400)).toBe("1 day");
    expect(span(2 * 86_400)).toBe("2 days");
    expect(span(86_400 + 5400)).toBe("1 day 1 hour 30 minutes");
    expect(span(86_399)).toBe("23 hours 59 minutes 59 seconds");
  });
});

describe("pay/offer", () => {
  const body = {
    salt: "11".repeat(32),
    token: "native",
    price: (25n * 10n ** 17n).toString(),
    deliverWindow: 7200,
    confirmWindow: 86_400,
    disputeWindow: 86_400,
    termsHash: "ab".repeat(32),
  };
  it("create asks in plain words and sends exactly those terms", async () => {
    const s = setup();
    const out = await s.run("/v2/pay/offer/create", body);
    expect(s.text()).toContain("2.5 QOR");
    expect(s.text()).toContain("2 hours from payment");
    expect(s.text()).toMatch(/arbiter +none: a dispute ends in a 50\/50 split 1 day/);
    expect(s.text()).toMatch(/cannot be changed afterwards/);
    expect(s.text()).toContain(out.offerId as string);
    const c = s.call();
    expect(c.functionName).toBe("createOffer");
    expect(c.args).toEqual([
      `0x${body.salt}`,
      NATIVE,
      25n * 10n ** 17n,
      NATIVE,
      7200,
      86_400,
      86_400,
      `0x${body.termsHash}`,
    ]);
    expect(s.sent[0]).toMatchObject({ to: ESCROW, maskRanges: [[0, 32]] });
    expect(s.sent[0]?.value).toBeUndefined();
  });

  it("refuses before asking what the escrow would refuse or the bridge will not send", async () => {
    const run = (over: Record<string, unknown>, w: Partial<World> = {}) => {
      const s = setup(w);
      return code(s.run("/v2/pay/offer/create", { ...body, ...over })).then((c) => {
        expect(s.asked).toEqual([]);
        return c;
      });
    };
    expect(await run({}, { allowed: false })).toBe("TOKEN_NOT_ALLOWED");
    expect(await run({ price: "999999999999" })).toBe("BAD_PARAMS"); // under the minimum
    expect(await run({ price: (QOR + 1n).toString() })).toBe("BAD_PARAMS"); // not whole millionths
    expect(await run({}, { floor: QOR })).toBe("BAD_PARAMS"); // needs an arbiter
    expect(await run({ arbiter: me })).toBe("BAD_PARAMS");
    expect(await run({ confirmWindow: 86_399 })).toBe("BAD_PARAMS");
    expect(await run({ price: (2n ** 96n).toString() })).toBe("BAD_PARAMS");
    expect(await run({ termsHash: "00".repeat(32) })).toBe("BAD_PARAMS");
  });

  it("close is the seller's alone, once", async () => {
    const mine = setup({ offers: new Map([[OFFER, offer({ payee: me })]]) });
    await mine.run("/v2/pay/offer/close", { offerId: OFFER });
    expect(mine.call()).toMatchObject({ functionName: "closeOffer", args: [OFFER] });
    expect(await code(setup().run("/v2/pay/offer/close", { offerId: OFFER }))).toBe(
      "NOT_AUTHORIZED",
    );
    const closed = setup({ offers: new Map([[OFFER, offer({ payee: me, open: false })]]) });
    expect(await code(closed.run("/v2/pay/offer/close", { offerId: OFFER }))).toBe("OFFER_CLOSED");
  });
});

describe("pay", () => {
  it("a payment in QOR carries the price as value and says amount, member, seller, order, terms, windows and the unmeasured note", async () => {
    const s = payer();
    const p = payBody();
    const out = await s.run("/v2/pay", p.body);
    const id = s.orderIdOf(OFFER, ks.handle.evmAddress as Hex, p.commit);
    expect(out.orderId).toBe(id);
    expect(out.reqCommit).toBe(p.commit);
    for (const part of [
      "1.5 QOR",
      `member        this account (${ks.handle.address})`,
      "aa".repeat(32),
      OTHER,
      OFFER,
      id,
      "2 days from payment",
      "1 day 1 hour 30 minutes to confirm or dispute",
      "does not give access by itself",
      NATIVE_VALUE_UNMEASURED_NOTE,
    ])
      expect(s.text()).toContain(part);
    expect(s.call()).toMatchObject({ functionName: "pay", args: [OFFER, p.commit] });
    expect(s.sent[0]?.value).toBe(15n * 10n ** 17n);
  });

  it("shouts when the money buys access for ANOTHER account, and takes no commitment on trust", async () => {
    const s = payer();
    const other = payBody(owner);
    await s.run("/v2/pay", other.body);
    expect(s.text()).toContain(`!! ANOTHER ACCOUNT: ${owner.address}`);
    expect(s.call().args).toEqual([OFFER, other.commit]);
    // a commitment of the page's own is not a field this route reads, and without the card nothing happens
    const t = payer();
    expect(await code(t.run("/v2/pay", { offerId: OFFER, reqCommit: "ee".repeat(32) }))).toBe(
      "BAD_PARAMS",
    );
    expect(t.routes["/v2/pay"]?.fields).not.toContain("reqCommit");
    // a card the chain would not confirm (signed by another key than the account's) pays for nobody
    const forged = card(owner, 1n);
    forged[forged.length - 1] = (forged.at(-1) as number) ^ 1;
    expect(await code(t.run("/v2/pay", { ...payBody().body, memberCard: b64(forged) }))).toBe(
      "CARD_INVALID",
    );
    expect(t.asked).toEqual([]);
  });

  it("refuses before asking: closed offer, removed token, no money, an order already paid, a refused yes sends nothing", async () => {
    const refused = async (w: Partial<World>, want: string) => {
      const s = payer(w);
      expect(await code(s.run("/v2/pay", payBody().body))).toBe(want);
      expect(s.asked).toEqual([]);
      expect(s.sent).toEqual([]);
    };
    await refused({ offers: new Map([[OFFER, offer({ open: false })]]) }, "OFFER_CLOSED");
    await refused({ allowed: false }, "TOKEN_NOT_ALLOWED");
    await refused({ balance: QOR }, "INSUFFICIENT_FUNDS");
    await refused({ offers: new Map() }, "UNKNOWN_OFFER");
    const paid = payer();
    const p = payBody();
    const id = paid.orderIdOf(OFFER, ks.handle.evmAddress as Hex, p.commit);
    paid.w.orders.set(id, { order: order(), offer: offer() });
    expect(await code(paid.run("/v2/pay", p.body))).toBe("ORDER_STATE");
    const no = payer({}, { refuse: true });
    expect(await code(no.run("/v2/pay", payBody().body))).toBe("CONFIRM_REFUSED");
    expect(no.sent).toEqual([]);
  });

  it("a token offer needs an exact allowance first, asked on its own, and then pays with no value", async () => {
    const w = {
      offers: new Map([[OFFER, offer({ token: TOKEN, price: 2_500_000n })]]),
      balance: 9_000_000n,
      symbol: "T\u202eST",
    };
    const s = payer(w);
    const { body } = payBody();
    expect(await code(s.run("/v2/pay", body))).toBe("NEEDS_APPROVAL");
    expect(s.asked).toEqual([]);
    await s.run("/v2/pay/approve", { offerId: OFFER });
    expect(s.text()).toContain("exactly 2.5 T\\u202eST = 2500000 raw units");
    expect(s.text()).toContain(TOKEN);
    expect(s.text()).toContain("aa".repeat(32));
    expect(s.text()).toMatch(/this moves nothing/);
    expect(s.sent[0]).toMatchObject({ to: TOKEN, codeHashes: [`0x${"44".repeat(32)}`] });
    const a = decodeFunctionData({ abi: erc20, data: s.sent[0]?.data as Hex });
    expect([a.functionName, (a.args[0] as string).toLowerCase(), a.args[1]]).toEqual([
      "approve",
      ESCROW,
      2_500_000n,
    ]);
    s.w.allowance = 2_500_000n;
    expect(await s.run("/v2/pay/approve", { offerId: OFFER })).toMatchObject({
      status: "already allowed",
    });
    expect(s.asked).toHaveLength(1);
    await s.run("/v2/pay", body);
    expect(s.text()).not.toContain(NATIVE_VALUE_UNMEASURED_NOTE);
    expect(s.sent[1]?.value).toBeUndefined();
    expect(await code(setup().run("/v2/pay/approve", { offerId: OFFER }))).toBe("BAD_PARAMS");
  });

  it("an allowance that is not zero can be reset on its own, for tokens that refuse to change one", async () => {
    const s = payer({
      offers: new Map([[OFFER, offer({ token: TOKEN, price: 2_500_000n })]]),
      allowance: 5n,
    });
    await s.run("/v2/pay/approve", { offerId: OFFER, reset: true });
    expect(s.text()).toMatch(/may take NOTHING of this token/);
    expect(decodeFunctionData({ abi: erc20, data: s.sent[0]?.data as Hex }).args[1]).toBe(0n);
    expect(await code(s.run("/v2/pay/approve", { offerId: OFFER, reset: "yes" }))).toBe(
      "BAD_PARAMS",
    );
  });
});

describe("the actions on an order", () => {
  const cases = [
    ["deliver", "markDelivered", "payee", [S.PAID]],
    ["decline", "decline", "payee", [S.PAID]],
    ["claim", "claim", "payee", [S.DELIVERED, S.CLAIMABLE]],
    ["confirm", "confirm", "payer", [S.DELIVERED]],
    ["dispute", "dispute", "payer", [S.DELIVERED]],
    ["refund", "refund", "anyone", [S.PAID]],
    ["split", "settleSplit", "anyone", [S.DISPUTED]],
    ["resolve", "resolve", "arbiter", [S.DISPUTED]],
  ] as const;
  const extra: Record<string, Record<string, unknown>> = {
    deliver: { deliveryRef: "ee".repeat(32) },
    resolve: { toPayerBps: 2500 },
  };
  const world = (who: string, st: number) => {
    const o = offer({
      payee: who === "payee" ? me : OTHER,
      arbiter: who === "arbiter" ? me : NATIVE,
    });
    const od = order({ payer: who === "payer" ? me : OTHER, state: st });
    return { orders: new Map([[ORDER, { order: od, offer: o }]]) };
  };

  it.each(cases)(
    "%s sends %s only for the %s, only from the right state",
    async (path, fn, who, from) => {
      const body = { orderId: ORDER, ...extra[path] };
      for (const st of [S.PAID, S.DELIVERED, S.CLAIMABLE, S.DISPUTED, S.CLOSED]) {
        const s = setup(world(who, st));
        const result = await code(s.run(`/v2/pay/${path}`, body));
        if ((from as readonly number[]).includes(st)) {
          expect(result).toBeUndefined();
          expect(s.call().functionName).toBe(fn);
          expect(s.call().args?.[0]).toBe(ORDER);
          expect(s.text()).toContain("1.5 QOR");
          expect(s.text()).toContain(ORDER);
          expect(s.sent[0]?.value).toBeUndefined();
        } else {
          expect(result).toBe("ORDER_STATE");
          expect(s.asked).toEqual([]);
        }
      }
      if (who !== "anyone") {
        const stranger = setup(world("nobody", from[0]));
        expect(await code(stranger.run(`/v2/pay/${path}`, body))).toBe("NOT_AUTHORIZED");
        expect(stranger.asked).toEqual([]);
      }
    },
  );

  it("says what cannot be undone, and an arbiter's split in money", async () => {
    const c = setup(world("payer", S.DELIVERED));
    await c.run("/v2/pay/confirm", { orderId: ORDER });
    expect(c.text()).toMatch(/give up the dispute and any refund; this cannot be undone/);
    const d = setup(world("payer", S.DELIVERED));
    await d.run("/v2/pay/dispute", { orderId: ORDER });
    expect(d.text()).toMatch(/no arbiter: 3 days from now anyone can split it 50\/50/);
    const r = setup(world("arbiter", S.DISPUTED));
    await r.run("/v2/pay/resolve", { orderId: ORDER, toPayerBps: 2500 });
    expect(r.text()).toContain("to the payer  0.375 QOR  (25%)");
    expect(r.text()).toContain("to the seller 1.125 QOR  (75%)");
    expect(await code(r.run("/v2/pay/resolve", { orderId: ORDER, toPayerBps: 10_001 }))).toBe(
      "BAD_PARAMS",
    );
  });
});

describe("a retry, and a credit that moves", () => {
  it("a confirm the node never answered, followed by the seller claiming at once, is 'not confirmed', not a refusal", async () => {
    const mine = offer();
    const od = order({ payer: me, state: S.DELIVERED });
    const s = setup({ orders: new Map([[ORDER, { order: od, offer: mine }]]) });
    s.ctx.confirm = async () => {};
    const routes = createPayRoutes({
      sleep: async () => {},
      planCall: (async () => ({
        expectedFeeUqor: 1n,
        windowCostUqor: 1n,
        window: { ok: true, live: true },
      })) as never,
      planWindow: (async () => ({})) as never,
      openWindow: (async () => ({ txHash: "W" })) as never,
      sendCall: (async () => {
        s.w.orders.set(ORDER, { order: { ...od, state: S.CLOSED }, offer: mine });
        throw new SignerError("NETWORK_UNAVAILABLE", "no answer");
      }) as never,
    });
    const out = (await (routes["/v2/pay/confirm"] as KeyRoute).run(s.ctx, {
      orderId: ORDER,
    })) as Record<string, string>;
    expect(out).toMatchObject({ status: "not confirmed", orderState: "closed", unconfirmed: true });
    expect(out.txHash).toBeUndefined();
  });

  it("a withdrawal sends nothing when the credit is no longer what the terminal showed", async () => {
    const s = setup({ credit: QOR });
    s.ctx.confirm = async () => {
      s.w.credit = 3n * QOR;
    };
    expect(await code(s.run("/v2/pay/withdraw", { token: "native" }))).toBe("CREDIT_CHANGED");
    expect(s.sent).toEqual([]);
  });
});

describe("pay/withdraw", () => {
  it("takes the whole credit to this account, and shouts when it goes elsewhere", async () => {
    const own = setup({ credit: QOR });
    await own.run("/v2/pay/withdraw", { token: "native" });
    expect(own.text()).toContain("1 QOR: your whole credit");
    expect(own.text()).toContain(`this account (${me})`);
    expect(own.call()).toMatchObject({ functionName: "withdraw" });
    const away = setup({ credit: QOR });
    await away.run("/v2/pay/withdraw", { token: "native", to: OTHER });
    expect(away.text()).toContain("!! ANOTHER ADDRESS");
    expect(await code(setup().run("/v2/pay/withdraw", { token: "native" }))).toBe(
      "NOTHING_TO_WITHDRAW",
    );
    expect(
      await code(setup({ credit: 1n }).run("/v2/pay/withdraw", { token: "native", to: NATIVE })),
    ).toBe("BAD_PARAMS");
  });
});

describe("the access request", () => {
  async function paidWorld() {
    const memberCard = card(ks.handle.identity(), 1n);
    const s = setup(
      { offers: new Map([[OFFER, offer({ payee: owner.evmAddress.toLowerCase() as Hex })]]) },
      { chain: rooms() },
    );
    const p = await s.run("/v2/pay/prepare", { offerId: OFFER, memberCard: b64(memberCard) });
    expect(s.asked).toEqual([]); // nothing is signed or sent by preparing
    const commit = p.reqCommit as Hex;
    const payer = OTHER; // another account may pay: the member is named only by the commitment
    const orderId = s.orderIdOf(OFFER, payer, commit);
    const the = s.w.offers.get(OFFER) as EscrowOffer;
    s.w.orders.set(orderId, { order: order({ payer, reqCommit: commit }), offer: the });
    const body = {
      offerId: OFFER,
      orderId,
      secret: p.secret as string,
      memberCard: b64(memberCard),
      ownerCard: b64(card(owner, 1n)),
    };
    return { s, body, orderId, commit, memberCard };
  }

  it("prepare then request: what comes out opens for the seller and passes the seller's checks", async () => {
    const { s, body, orderId, commit } = await paidWorld();
    const out = await s.run("/v2/pay/request", body);
    expect(s.sent).toEqual([]);
    expect(s.text()).toContain(orderId);
    expect(s.text()).toContain(owner.address);
    expect(s.text()).toContain("1.5 QOR");
    expect(s.text()).toMatch(/the seller learns your account address and card/);
    const sealed = Uint8Array.from(Buffer.from(out.sealed as string, "base64url"));
    expect(sealed.length).toBe(SEALED_REQUEST_BYTES);
    const bytes = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));
    const opened = openAccessRequest({
      chainId: "qorechain-diana",
      escrow: bytes(ESCROW),
      orderId: bytes(orderId),
      keys: owner.seal,
      sealed,
    });
    expect(opened).not.toBeNull();
    const verdict = checkAccessRequest(opened as NonNullable<typeof opened>, {
      evmChainId: 9800,
      escrow: bytes(ESCROW),
      offerId: bytes(OFFER),
      orderCommit: bytes(commit),
      memberPublicKey: (a) => (a === ks.handle.address ? ks.handle.identity().pqc.publicKey : null),
    });
    expect(verdict.ok).toBe(true);
  });

  it("signs nothing for another secret, another offer, a seller card that is not the payee, or someone else's member card", async () => {
    const { s, body } = await paidWorld();
    const no = async (over: Record<string, unknown>, want: string) => {
      expect(await code(s.run("/v2/pay/request", { ...body, ...over }))).toBe(want);
      expect(s.asked).toEqual([]);
    };
    await no({ secret: b64(new Uint8Array(32).fill(1)) }, "REQUEST_MISMATCH");
    await no({ offerId: toHex(new Uint8Array(32).fill(3)) }, "REQUEST_MISMATCH");
    await no({ memberCard: b64(card(owner, 2n)) }, "CARD_INVALID");
    const the = s.w.offers.get(OFFER) as EscrowOffer;
    const od = s.w.orders.get(body.orderId)?.order as EscrowOrder;
    s.w.orders.set(body.orderId, { order: od, offer: { ...the, payee: OTHER } });
    await no({}, "REQUEST_MISMATCH");
    s.w.orders.set(body.orderId, { order: { ...od, state: S.CLOSED }, offer: the });
    await no({}, "ORDER_STATE");
  });
});
