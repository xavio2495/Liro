import { randomBytes } from "node:crypto";
import { ESCROW_LIMITS, ESCROW_NATIVE_TOKEN, ESCROW_ORDER_STATE, liroEscrowAbi } from "@liro/abi";
import { v2 } from "@liro/envelope";
import { type Abi, encodeFunctionData, type Hex, isAddress, parseAbi } from "viem";
import { assertSendAllowed, SignerError } from "../config.js";
import { planEvmCall, sendEvmCall } from "../evm-call.js";
import { WEI_PER_UQOR } from "../gas.js";
import { buildAccessRequest, newSecret, reqCommit } from "../pay-request.js";
import { escapeControl } from "../redact.js";
import { broadcastWindow, planWindowFor } from "../window-plan.js";
import { type CallDeps, confirmedCall } from "./confirmed-call.js";
import { b64u } from "./crypto.js";
import type { EscrowContext, EscrowOffer, EscrowOrder } from "./escrow-chain.js";
import { type KeyRoute, type RouteCtx, reqBytes, reqInt, reqString } from "./routes.js";
import { resolveRecipients } from "./routes-seal.js";

/**
 * Paid access (SPEC-PAYMENT §3, §4): every action of the escrow that a person takes, as a bridge route. The page names an
 * offer or an order and nothing else; the amount, the token, who is paid, the windows and what cannot be undone are read from
 * the pinned escrow and shown in the terminal, and one yes sends exactly that call. Early refusals cover who may act and the
 * order's state; whether a window is over is left to the simulation, which asks the chain's clock and not this machine's.
 *
 * Two routes send nothing: `pay/prepare` makes the commitment a payment names the member by, and `pay/request` signs, with
 * the member's account key, the request that tells the owner whom to let in (sealed to the owner).
 */

/**
 * The ONE place the unmeasured facts about native value are said (SPEC-PAYMENT F1, F2). Delete it, and its one use, when the
 * user's test transactions have measured both.
 */
export const NATIVE_VALUE_UNMEASURED_NOTE =
  "not yet measured on this chain: how it treats a native amount, and whether your window's cap counts it (the bridge assumes it does, and only sends whole millionths of a QOR)";

const REAL: CallDeps = {
  planCall: planEvmCall,
  sendCall: sendEvmCall,
  planWindow: planWindowFor,
  openWindow: broadcastWindow,
};

const erc20 = parseAbi([
  "function approve(address spender, uint256 amount) returns (bool)",
  "event Approval(address indexed owner, address indexed spender, uint256 value)",
]);

const HEX32 = /^(0x)?[0-9a-f]{64}$/;
const ZERO32 = `0x${"00".repeat(32)}` as Hex;
const bytesOf = (h: string): Uint8Array =>
  Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const hexOf = (b: Uint8Array): Hex => `0x${Buffer.from(b).toString("hex")}`;
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const bad = (m: string) => new SignerError("BAD_PARAMS", m);
const state = (m: string) => new SignerError("ORDER_STATE", m);

function reqHex32(b: Record<string, unknown>, name: string, nonZero = false): Hex {
  const v = reqString(b, name, 66);
  if (!HEX32.test(v)) throw bad(`${name} must be 32 bytes in lowercase hex`);
  const out = `0x${v.replace(/^0x/, "")}` as Hex;
  if (nonZero && out === ZERO32) throw bad(`${name} must not be zero`);
  return out;
}

function reqAddr(b: Record<string, unknown>, name: string): Hex {
  const v = reqString(b, name, 42);
  if (!isAddress(v, { strict: false })) throw bad(`${name} must be a 0x address`);
  return v.toLowerCase() as Hex;
}

/** `"native"` or a token address. */
function reqToken(b: Record<string, unknown>, name: string): Hex {
  return b[name] === "native" ? (ESCROW_NATIVE_TOKEN as Hex) : reqAddr(b, name);
}

/** An amount in a token's smallest units, as a decimal string (it does not fit a number). */
function reqAmount(b: Record<string, unknown>, name: string): bigint {
  const v = reqString(b, name, 40);
  if (!/^[1-9][0-9]*$/.test(v)) throw bad(`${name} must be a positive decimal string`);
  const n = BigInt(v);
  if (n >= 2n ** 96n) throw bad(`${name} is larger than the escrow can hold`);
  return n;
}

const isNative = (token: string) => same(token, ESCROW_NATIVE_TOKEN);

function decimalText(raw: bigint, decimals: number): string {
  if (decimals === 0) return raw.toString();
  const s = raw.toString().padStart(decimals + 1, "0");
  const frac = s.slice(-decimals).replace(/0+$/, "");
  return `${s.slice(0, -decimals)}${frac ? `.${frac}` : ""}`;
}

/** The amount as the person reads it, with the token's own address when it is not the native coin (a symbol can be faked). */
async function money(esc: EscrowContext, token: Hex, raw: bigint): Promise<string> {
  if (isNative(token)) return `${decimalText(raw, 18)} QOR`;
  const info = await esc.views.tokenInfo(token);
  const symbol = escapeControl(info.symbol).slice(0, 16);
  if (!Number.isInteger(info.decimals) || info.decimals < 0 || info.decimals > 36)
    throw new SignerError("TOKEN_NOT_ALLOWED", "the token reports decimals that cannot be shown");
  // the decimals are the token's own claim, so the raw units are shown beside the amount they were turned into
  return `${decimalText(raw, info.decimals)} ${symbol} = ${raw} raw units (token ${token})`;
}

/** A window in words, exact: never rounded up. */
export function span(seconds: number): string {
  const parts: string[] = [];
  let left = seconds;
  for (const [name, size] of [
    ["day", 86_400],
    ["hour", 3_600],
    ["minute", 60],
    ["second", 1],
  ] as const) {
    const n = Math.floor(left / size);
    if (n > 0) parts.push(`${n} ${name}${n === 1 ? "" : "s"}`);
    left -= n * size;
  }
  return parts.join(" ") || "0 seconds";
}

const when = (t: bigint): string => new Date(Number(t) * 1000).toISOString();

const arbiterLine = (o: EscrowOffer): string =>
  isNative(o.arbiter)
    ? `arbiter       none: a dispute ends in a 50/50 split ${span(o.disputeWindow)} after it is raised`
    : `arbiter       ${o.arbiter}: divides a dispute within ${span(o.disputeWindow)}; if they do not, it is split 50/50`;

const windowLines = (o: EscrowOffer): string[] => [
  `delivery      the seller has ${span(o.deliverWindow)} from payment; after that anyone can refund the payer in full`,
  `confirm       after delivery the payer has ${span(o.confirmWindow)} to confirm or dispute; after that the seller can claim`,
  arbiterLine(o),
];

function requireSend(ctx: RouteCtx): void {
  const profile = ctx.net().profile ?? "diana";
  assertSendAllowed();
  if (!ctx.ks.handle.canSendOn(profile)) {
    throw new SignerError(
      "SEND_NOT_ALLOWED",
      `this keystore may not send on ${profile}: run keys allow-send`,
    );
  }
}

interface Send {
  ctx: RouteCtx;
  deps: CallDeps;
  esc: EscrowContext;
  data: Hex;
  what: string;
  title: string;
  lines: string[];
  /** another contract than the escrow (an approve is a call on the token) */
  target?: { to: Hex; codeHashes: readonly string[]; abi: Abi };
  value?: bigint;
  recheck: () => Promise<void>;
  alreadyDone: () => Promise<boolean>;
}

/** One confirmed call, and what the answer says about it. */
async function send(s: Send): Promise<Record<string, unknown>> {
  const target = s.target ?? {
    to: s.esc.address,
    codeHashes: s.esc.codeHashes,
    abi: liroEscrowAbi as Abi,
    maskRanges: s.esc.maskRanges,
  };
  const call = await confirmedCall({
    ctx: s.ctx,
    deps: s.deps,
    target,
    data: s.data,
    selector: s.data.slice(0, 10),
    ...(s.value ? { value: s.value } : {}),
    what: s.what,
    title: s.title,
    recheck: async () => {
      await s.esc.verifyIdentity();
      await s.recheck();
    },
    alreadyDone: s.alreadyDone,
    lines: (plan, windowLine) => [
      `account       ${s.ctx.id.address}  (${s.ctx.id.evmAddress})`,
      ...s.lines,
      `escrow        ${s.esc.address} on EVM chain ${s.esc.evmChainId}${s.esc.source === "dev-override" ? "  !! DEVELOPMENT OVERRIDE" : ""}`,
      `fee           about ${plan.expectedFeeUqor} uqor, at most ${plan.windowCostUqor} uqor`,
      windowLine,
    ],
  });
  return {
    ...(call.sent ? { txHash: call.sent.txHash, block: call.sent.block } : {}),
    ...(call.windowOpened ? { windowTxHash: call.windowOpened } : {}),
    attempts: call.attempts,
    ...(call.recordedByEarlierAttempt ? { unconfirmed: true } : {}),
  };
}

const encode = (functionName: string, args: readonly unknown[]): Hex =>
  encodeFunctionData({ abi: liroEscrowAbi as Abi, functionName, args });

/** An order that may not exist yet: only the escrow's own "unknown" answer means that; any other failure is passed on. */
async function findOrder(esc: EscrowContext, orderId: Hex) {
  try {
    return await esc.views.order(orderId);
  } catch (e) {
    if (e instanceof SignerError && e.code === "UNKNOWN_ORDER") return undefined;
    throw e;
  }
}

async function openOffer(esc: EscrowContext, offerId: Hex): Promise<EscrowOffer> {
  const o = await esc.views.offer(offerId);
  if (!o.open) throw new SignerError("OFFER_CLOSED", "this offer takes no new payments");
  if (!(await esc.views.tokenConfig(o.token)).allowed) {
    throw new SignerError(
      "TOKEN_NOT_ALLOWED",
      "the escrow no longer accepts this offer's token: it takes no new payments",
    );
  }
  return o;
}

/** The member card of THIS account: what the commitment binds and what the request signs for. */
function ownCard(ctx: RouteCtx, esc: EscrowContext, bytes: Uint8Array): Uint8Array {
  const fail = (why: string) => new SignerError("CARD_INVALID", `the member card ${why}`);
  let card: v2.CardV2;
  try {
    card = v2.decodeCardV2(bytes);
  } catch {
    throw fail("does not decode");
  }
  if (card.account !== ctx.id.address)
    throw fail("is for another account: the member's own signer makes the request");
  if (!v2.verifyCardV2Signature(ctx.id.pqc.publicKey, card))
    throw fail("is not signed by this keystore's current key");
  if (card.evmChainId !== esc.evmChainId) throw fail("is for another network");
  if (card.expiresAt <= BigInt(Math.floor(ctx.now().getTime() / 1000)))
    throw fail("has expired: issue a new one");
  return v2.cardV2Hash(bytes);
}

export function createPayRoutes(deps: CallDeps = REAL): Record<string, KeyRoute> {
  const offerCreate: KeyRoute = {
    fields: [
      "salt",
      "token",
      "price",
      "arbiter",
      "deliverWindow",
      "confirmWindow",
      "disputeWindow",
      "termsHash",
    ],
    async run(ctx, b) {
      const salt = b.salt === undefined ? hexOf(randomBytes(32)) : reqHex32(b, "salt");
      const token = reqToken(b, "token");
      const price = reqAmount(b, "price");
      const arbiter =
        b.arbiter === undefined ? (ESCROW_NATIVE_TOKEN as Hex) : reqAddr(b, "arbiter");
      const L = ESCROW_LIMITS;
      const deliver = reqInt(b, "deliverWindow", L.MIN_DELIVER_WINDOW, L.MAX_DELIVER_WINDOW);
      const confirm = reqInt(b, "confirmWindow", L.MIN_CONFIRM_WINDOW, L.MAX_CONFIRM_WINDOW);
      const dispute = reqInt(b, "disputeWindow", L.MIN_DISPUTE_WINDOW, L.MAX_DISPUTE_WINDOW);
      const termsHash = reqHex32(b, "termsHash", true);
      const esc = await ctx.escrow();
      requireSend(ctx);
      const me = ctx.id.evmAddress.toLowerCase() as Hex;
      if (same(arbiter, me)) throw bad("you cannot be the arbiter of your own offer");
      const cfg = await esc.views.tokenConfig(token);
      if (!cfg.allowed)
        throw new SignerError("TOKEN_NOT_ALLOWED", "the escrow does not accept this token");
      if (price < cfg.minPrice)
        throw bad(`the price is under the escrow's minimum for this token (${cfg.minPrice})`);
      if (isNative(token)) {
        const quantum = await esc.views.nativeQuantum();
        if (price % WEI_PER_UQOR !== 0n || price % quantum !== 0n)
          throw bad("a price in QOR must be a whole number of millionths of a QOR");
      }
      if (isNative(arbiter) && price >= cfg.arbiterFloor)
        throw bad(`an offer at or above ${cfg.arbiterFloor} units must name an arbiter`);
      const offerId = await esc.views.offerIdOf(me, salt);
      const offer: EscrowOffer = {
        payee: me,
        open: true,
        token,
        price,
        arbiter,
        deliverWindow: deliver,
        confirmWindow: confirm,
        disputeWindow: dispute,
        termsHash,
      };
      const exists = async () => {
        try {
          return same((await esc.views.offer(offerId)).payee, me);
        } catch (e) {
          if (e instanceof SignerError && e.code === "UNKNOWN_OFFER") return false;
          throw e;
        }
      };
      const amount = await money(esc, token, price);
      const sent = await send({
        ctx,
        deps,
        esc,
        what: "offer",
        title: "offer access for a price",
        data: encode("createOffer", [
          salt,
          token,
          price,
          arbiter,
          deliver,
          confirm,
          dispute,
          termsHash,
        ]),
        lines: [
          `price         ${amount}, paid to this account`,
          `offer         ${offerId}`,
          `terms hash    ${termsHash}  (binds the listing you publish to this offer)`,
          ...windowLines(offer),
          "an offer cannot be changed afterwards; closing it only stops new payments",
        ],
        recheck: async () => {
          if (!(await esc.views.tokenConfig(token)).allowed)
            throw new SignerError("TOKEN_NOT_ALLOWED", "the escrow does not accept this token");
        },
        alreadyDone: exists,
      });
      return { status: "offer created", offerId, salt, ...sent };
    },
  };

  const offerClose: KeyRoute = {
    fields: ["offerId"],
    async run(ctx, b) {
      const offerId = reqHex32(b, "offerId");
      const esc = await ctx.escrow();
      requireSend(ctx);
      const check = async () => {
        const o = await esc.views.offer(offerId);
        if (!same(o.payee, ctx.id.evmAddress))
          throw new SignerError("NOT_AUTHORIZED", "only the offer's seller can close it");
        if (!o.open) throw new SignerError("OFFER_CLOSED", "this offer is already closed");
        return o;
      };
      const o = await check();
      const sent = await send({
        ctx,
        deps,
        esc,
        what: "closing of the offer",
        title: "close an offer to new payments",
        data: encode("closeOffer", [offerId]),
        lines: [
          `offer         ${offerId}`,
          `price         ${await money(esc, o.token, o.price)}`,
          "no new payments are accepted; orders already paid go on as before; it cannot be reopened",
        ],
        recheck: async () => void (await check()),
        alreadyDone: async () => !(await esc.views.offer(offerId)).open,
      });
      return { status: "offer closed", offerId, ...sent };
    },
  };

  const prepare: KeyRoute = {
    fields: ["offerId", "memberCard"],
    async run(ctx, b) {
      const offerId = reqHex32(b, "offerId");
      const card = reqBytes(b, "memberCard");
      const esc = await ctx.escrow();
      const cardHash = ownCard(ctx, esc, card);
      await openOffer(esc, offerId);
      const secret = newSecret();
      try {
        return {
          reqCommit: hexOf(reqCommit(bytesOf(offerId), cardHash, secret)),
          cardHash: hexOf(cardHash),
          secret: ctx.sealResult(secret),
        };
      } finally {
        secret.fill(0);
      }
    },
  };

  const approve: KeyRoute = {
    fields: ["offerId", "reset"],
    async run(ctx, b) {
      const offerId = reqHex32(b, "offerId");
      if (b.reset !== undefined && typeof b.reset !== "boolean")
        throw bad("reset must be true or false");
      const reset = b.reset === true;
      const esc = await ctx.escrow();
      requireSend(ctx);
      const o = await openOffer(esc, offerId);
      if (isNative(o.token))
        throw bad("this offer is priced in QOR: there is nothing to allow, pay it directly");
      const me = ctx.id.evmAddress as Hex;
      const wanted = reset ? 0n : o.price;
      const allowance = () => esc.views.allowance(o.token, me, esc.address);
      const done = async () => (reset ? (await allowance()) === 0n : (await allowance()) >= wanted);
      if (await done())
        return { status: reset ? "nothing is allowed" : "already allowed", offerId };
      const before = await allowance();
      const codeHash = await esc.views.codeHashOf(o.token);
      const sent = await send({
        ctx,
        deps,
        esc,
        what: "allowance",
        title: "let the escrow take a token payment",
        target: { to: o.token, codeHashes: [codeHash], abi: erc20 as Abi },
        data: encodeFunctionData({
          abi: erc20,
          functionName: "approve",
          args: [esc.address, wanted],
        }),
        lines: [
          reset
            ? `reset         the escrow may take NOTHING of this token from this account (it may take ${await money(esc, o.token, before)} now)`
            : `allow         the escrow to take exactly ${await money(esc, o.token, wanted)} from this account`,
          `for           offer ${offerId}, sold by ${o.payee}`,
          `terms hash    ${o.termsHash}`,
          "this moves nothing: a payment is a separate step you confirm on its own",
        ],
        recheck: async () => void (await openOffer(esc, offerId)),
        alreadyDone: done,
      }).catch((e: unknown) => {
        if (!reset && before > 0n && e instanceof SignerError && e.code === "WOULD_REVERT") {
          throw new SignerError(
            "WOULD_REVERT",
            `${e.message} The escrow is already allowed ${before} raw units, and some tokens refuse to change an allowance that is not zero: reset it first (pay/approve with reset: true), then allow again.`,
          );
        }
        throw e;
      });
      return { status: reset ? "reset" : "allowed", offerId, ...sent };
    },
  };

  // The page does not get to choose the commitment: it hands over the member's card and the secret, and the commitment is
  // made HERE from them, so the terminal can say which account this money buys access for. A commitment taken on trust would
  // let a hostile page have the person pay for somebody else.
  const pay: KeyRoute = {
    fields: ["offerId", "memberCard", "secret"],
    async run(ctx, b) {
      const offerId = reqHex32(b, "offerId");
      const memberCard = reqBytes(b, "memberCard");
      const secret = reqBytes(b, "secret", 32);
      const esc = await ctx.escrow();
      requireSend(ctx);
      const me = ctx.id.evmAddress as Hex;
      const chain = await ctx.chain();
      // the card is judged against the chain as a seller will judge it: nobody pays for a card that will be refused
      const nowSec = BigInt(Math.floor(ctx.now().getTime() / 1000));
      const [member] = await resolveRecipients(chain, [memberCard], [{ expiresAt: 0n }], nowSec);
      if (!member) throw new SignerError("CARD_INVALID", "the member card cannot be used");
      const mine = member.address === ctx.id.address;
      const commit = hexOf(reqCommit(bytesOf(offerId), v2.cardV2Hash(memberCard), secret));
      const orderId = await esc.views.orderIdOf(offerId, me, commit);
      const check = async () => {
        const o = await openOffer(esc, offerId);
        if (await findOrder(esc, orderId))
          throw state("this payment was already made: the order exists");
        if (isNative(o.token)) {
          if (o.price % WEI_PER_UQOR !== 0n)
            throw bad("this price is not a whole number of millionths of a QOR: it is not sent");
          if ((await esc.views.nativeBalance(me)) <= o.price)
            throw new SignerError(
              "INSUFFICIENT_FUNDS",
              "this account does not hold the price plus a fee",
            );
        } else {
          if ((await esc.views.tokenBalance(o.token, me)) < o.price)
            throw new SignerError("INSUFFICIENT_FUNDS", "this account does not hold the price");
          if ((await esc.views.allowance(o.token, me, esc.address)) < o.price)
            throw new SignerError(
              "NEEDS_APPROVAL",
              "the escrow may not take this token yet: allow it first (pay/approve)",
            );
        }
        return o;
      };
      const o = await check();
      const amount = await money(esc, o.token, o.price);
      const sent = await send({
        ctx,
        deps,
        esc,
        what: "payment",
        title: "pay for access",
        data: encode("pay", [offerId, commit]),
        ...(isNative(o.token) ? { value: o.price } : {}),
        lines: [
          `pay           ${amount} into the escrow`,
          `seller        ${o.payee}`,
          `offer         ${offerId}`,
          `order         ${orderId}`,
          mine
            ? `member        this account (${member.address}): the access you pay for goes to it`
            : `member        !! ANOTHER ACCOUNT: ${member.address}. The access you pay for goes to THAT account, not to this one`,
          `terms hash    ${o.termsHash}  (compare it with the listing you read: this signer cannot check a listing)`,
          ...windowLines(o),
          "paying does not give access by itself: send the seller the access request, then open the document and confirm",
          "public on chain: that this address paid this seller this amount (not which document, not the member)",
          ...(isNative(o.token) ? [NATIVE_VALUE_UNMEASURED_NOTE] : []),
        ],
        recheck: async () => void (await check()),
        alreadyDone: async () => (await findOrder(esc, orderId)) !== undefined,
      });
      return {
        status: "paid",
        offerId,
        orderId,
        reqCommit: commit,
        member: member.address,
        ...sent,
      };
    },
  };

  const request: KeyRoute = {
    fields: ["offerId", "orderId", "secret", "memberCard", "ownerCard"],
    async run(ctx, b) {
      const offerId = reqHex32(b, "offerId");
      const orderId = reqHex32(b, "orderId");
      const secret = reqBytes(b, "secret", 32);
      const memberCard = reqBytes(b, "memberCard");
      const ownerCard = reqBytes(b, "ownerCard");
      const esc = await ctx.escrow();
      const chain = await ctx.chain();
      const cardHash = ownCard(ctx, esc, memberCard);
      const commit = reqCommit(bytesOf(offerId), cardHash, secret);
      const mismatch = (m: string) => new SignerError("REQUEST_MISMATCH", m);
      const check = async () => {
        const { order, offer } = await esc.views.order(orderId);
        if (!same(await esc.views.orderIdOf(offerId, order.payer, order.reqCommit), orderId))
          throw mismatch("this order does not belong to this offer");
        if (!same(order.reqCommit, hexOf(commit)))
          throw mismatch(
            "the order was not paid with this member card and this secret, so nothing was signed",
          );
        if (order.state !== ESCROW_ORDER_STATE.PAID)
          throw state("the seller is only asked while the order is paid and not yet delivered");
        return { order, offer };
      };
      const { order, offer } = await check();
      // the request is sealed to the SELLER: the card is judged against the chain now, and its account must be the payee
      const nowSec = BigInt(Math.floor(ctx.now().getTime() / 1000));
      const [owner] = await resolveRecipients(chain, [ownerCard], [{ expiresAt: 0n }], nowSec);
      if (!owner) throw new SignerError("CARD_INVALID", "the seller's card cannot be used");
      if (!same(hexOf(chain.keys.account20(owner.address)), offer.payee))
        throw mismatch("the seller's card is not the account this offer pays: nothing was signed");
      await ctx.confirm({
        title: "ask the seller for access",
        lines: [
          `member        ${ctx.id.address}`,
          `order         ${orderId}`,
          `offer         ${offerId}`,
          `paid          ${await money(esc, offer.token, order.amount)}`,
          `seller        ${owner.address}  (${offer.payee})`,
          `deliver by    ${when(order.deliverBy)}`,
          "signs, with your account key, that you are the member for this order; sealed so only the seller can read it",
          "the seller learns your account address and card; nothing is sent to the chain",
        ],
      });
      await check();
      const sealed = buildAccessRequest({
        chainId: chain.expected.chainId,
        evmChainId: esc.evmChainId,
        escrow: bytesOf(esc.address),
        orderId: bytesOf(orderId),
        secret,
        memberCard,
        memberSecretKey: ctx.id.pqc.secretKey,
        owner: owner.recipient.recipient,
        commit,
      });
      return { sealed: b64u(sealed), orderId, payee: offer.payee, chainId: esc.evmChainId };
    },
  };

  interface Facts {
    order: EscrowOrder;
    offer: EscrowOffer;
    amount: string;
    /** another amount of the order's token, in the same words */
    money: (raw: bigint) => Promise<string>;
  }
  /** The actions on one order: who may, from which state, what the terminal says, and the state that means it is done. */
  const onOrder = (a: {
    fn: string;
    what: string;
    title: string;
    status: string;
    who: "payer" | "payee" | "arbiter" | "anyone";
    from: readonly number[];
    done: number;
    extra?: readonly string[];
    args?: (b: Record<string, unknown>) => readonly unknown[];
    lines: (f: Facts, args: readonly unknown[]) => string[] | Promise<string[]>;
  }): KeyRoute => ({
    fields: ["orderId", ...(a.extra ?? [])],
    async run(ctx, b) {
      const orderId = reqHex32(b, "orderId");
      const args = a.args?.(b) ?? [];
      const esc = await ctx.escrow();
      requireSend(ctx);
      const me = ctx.id.evmAddress;
      const check = async () => {
        const { order, offer } = await esc.views.order(orderId);
        const allowed =
          a.who === "anyone" ||
          (a.who === "payer" && same(order.payer, me)) ||
          (a.who === "payee" && same(offer.payee, me)) ||
          (a.who === "arbiter" && !isNative(offer.arbiter) && same(offer.arbiter, me));
        if (!allowed)
          throw new SignerError(
            "NOT_AUTHORIZED",
            `only the order's ${a.who === "payee" ? "seller" : a.who} can do this`,
          );
        if (!a.from.includes(order.state))
          throw state(`this cannot be done while the order is ${stateName(order.state)}`);
        return { order, offer };
      };
      const { order, offer } = await check();
      const say = (raw: bigint) => money(esc, offer.token, raw);
      const facts: Facts = { order, offer, amount: await say(order.amount), money: say };
      const own = await a.lines(facts, args);
      const sent = await send({
        ctx,
        deps,
        esc,
        what: a.what,
        title: a.title,
        data: encode(a.fn, [orderId, ...args]),
        lines: [
          `order         ${orderId}`,
          `amount        ${facts.amount}`,
          `payer         ${order.payer}`,
          `seller        ${offer.payee}`,
          ...own,
        ],
        recheck: async () => void (await check()),
        // a retry is only for an order still where it was: once it has moved, nothing more is sent
        alreadyDone: async () => !a.from.includes((await esc.views.order(orderId)).order.state),
      });
      if (sent.unconfirmed) {
        // the node never answered for our transaction and the order moved: ours, or somebody else's call, did it
        const now = stateName((await esc.views.order(orderId)).order.state);
        return {
          status: "not confirmed",
          orderId,
          orderState: now,
          note: `the order is now ${now}. The node did not confirm this ${a.what}: it may have landed, or another call may have moved the order. Check the order before relying on it.`,
          ...sent,
        };
      }
      return { status: a.status, orderId, ...sent };
    },
  });

  const S = ESCROW_ORDER_STATE;
  const deliver = onOrder({
    fn: "markDelivered",
    what: "delivery mark",
    title: "mark an order delivered",
    status: "marked delivered",
    who: "payee",
    from: [S.PAID],
    done: S.DELIVERED,
    extra: ["deliveryRef"],
    args: (b) => [reqHex32(b, "deliveryRef", true)],
    lines: ({ order, offer }, [ref]) => [
      `delivery ref  ${ref as string}`,
      `deadline      ${when(order.deliverBy)}: after it this is refused and the payer is refunded`,
      `starts        the payer's ${span(offer.confirmWindow)} to confirm or dispute; after that you can claim`,
      arbiterLine(offer),
      "do this only after the new version that lets the buyer in is recorded: the chain does not check it",
    ],
  });

  const confirm = onOrder({
    fn: "confirm",
    what: "confirmation",
    title: "confirm you received access",
    status: "confirmed",
    who: "payer",
    from: [S.DELIVERED],
    done: S.CLAIMABLE,
    lines: ({ amount }) => [
      `releases      ${amount} to the seller, who can claim it at once`,
      "you give up the dispute and any refund; this cannot be undone",
      "confirm only if you have opened the document",
    ],
  });

  const dispute = onOrder({
    fn: "dispute",
    what: "dispute",
    title: "dispute a delivery",
    status: "disputed",
    who: "payer",
    from: [S.DELIVERED],
    done: S.DISPUTED,
    lines: ({ order, offer }) => [
      `window        until ${when(order.deliveredAt + BigInt(offer.confirmWindow))}; later it is refused`,
      isNative(offer.arbiter)
        ? `outcome       no arbiter: ${span(offer.disputeWindow)} from now anyone can split it 50/50 (the odd unit to the payer)`
        : `outcome       the arbiter ${offer.arbiter} decides within ${span(offer.disputeWindow)}; if they do not, it is split 50/50`,
      "a dispute cannot be withdrawn",
    ],
  });

  const claim = onOrder({
    fn: "claim",
    what: "claim",
    title: "claim a payment",
    status: "claimed",
    who: "payee",
    from: [S.DELIVERED, S.CLAIMABLE],
    done: S.CLOSED,
    lines: ({ order, offer, amount }) => [
      order.state === S.CLAIMABLE
        ? "the payer confirmed"
        : `the payer has not confirmed: allowed only from ${when(order.deliveredAt + BigInt(offer.confirmWindow))}`,
      `credits       ${amount} to you inside the escrow; take it out with withdraw`,
    ],
  });

  const decline = onOrder({
    fn: "decline",
    what: "refusal of the order",
    title: "turn an order down",
    status: "declined",
    who: "payee",
    from: [S.PAID],
    done: S.CLOSED,
    lines: ({ amount }) => [
      `returns       ${amount} to the payer's credit in the escrow, in full`,
      "the order is closed for good",
    ],
  });

  const refund = onOrder({
    fn: "refund",
    what: "refund",
    title: "refund an order that was not delivered",
    status: "refunded",
    who: "anyone",
    from: [S.PAID],
    done: S.CLOSED,
    lines: ({ order, amount }) => [
      `allowed       only after ${when(order.deliverBy)} (the delivery deadline)`,
      `credits       ${amount} to the PAYER inside the escrow (whoever sends this); the payer takes it out with withdraw`,
    ],
  });

  const split = onOrder({
    fn: "settleSplit",
    what: "split",
    title: "split a disputed payment",
    status: "split",
    who: "anyone",
    from: [S.DISPUTED],
    done: S.CLOSED,
    lines: ({ order, offer }) => [
      `allowed       only from ${when(order.disputedAt + BigInt(offer.disputeWindow))}`,
      "splits        half to the payer and half to the seller (the odd unit to the payer), as credits in the escrow",
    ],
  });

  const resolve = onOrder({
    fn: "resolve",
    what: "decision",
    title: "decide a dispute as arbiter",
    status: "decided",
    who: "arbiter",
    from: [S.DISPUTED],
    done: S.CLOSED,
    extra: ["toPayerBps"],
    args: (b) => [reqInt(b, "toPayerBps", 0, 10_000)],
    lines: async ({ order, offer, money: say }, [bps]) => {
      const toPayer = (order.amount * BigInt(bps as number)) / 10_000n;
      return [
        `to the payer  ${await say(toPayer)}  (${(bps as number) / 100}%)`,
        `to the seller ${await say(order.amount - toPayer)}  (${(10_000 - (bps as number)) / 100}%)`,
        `window        until ${when(order.disputedAt + BigInt(offer.disputeWindow))}`,
        "your decision is final",
      ];
    },
  });

  const withdraw: KeyRoute = {
    fields: ["token", "to"],
    async run(ctx, b) {
      const token = reqToken(b, "token");
      const me = ctx.id.evmAddress.toLowerCase() as Hex;
      const to = b.to === undefined ? me : reqAddr(b, "to");
      if (same(to, ESCROW_NATIVE_TOKEN)) throw bad("to must not be the zero address");
      const esc = await ctx.escrow();
      requireSend(ctx);
      const credit = () => esc.views.creditOf(token, me);
      const amount = await credit();
      if (amount === 0n)
        throw new SignerError(
          "NOTHING_TO_WITHDRAW",
          "the escrow holds nothing for you in this token",
        );
      const sent = await send({
        ctx,
        deps,
        esc,
        what: "withdrawal",
        title: "withdraw from the escrow",
        data: encode("withdraw", [token, to]),
        lines: [
          `amount        ${await money(esc, token, amount)}: your whole credit in this token`,
          same(to, me)
            ? `to            this account (${to})`
            : `to            !! ANOTHER ADDRESS: ${to}. Money sent there cannot be taken back`,
        ],
        // the contract pays out the WHOLE credit: if it is no longer what the terminal showed, ask again
        recheck: async () => {
          const now = await credit();
          if (now === 0n) throw new SignerError("NOTHING_TO_WITHDRAW", "the credit is gone");
          if (now !== amount)
            throw new SignerError(
              "CREDIT_CHANGED",
              `your credit changed from ${amount} to ${now} raw units: nothing was sent. Ask again.`,
            );
        },
        alreadyDone: async () => (await credit()) === 0n,
      });
      return { status: "withdrawn", amount: amount.toString(), to, ...sent };
    },
  };

  return {
    "/v2/pay/offer/create": offerCreate,
    "/v2/pay/offer/close": offerClose,
    "/v2/pay/prepare": prepare,
    "/v2/pay/approve": approve,
    "/v2/pay": pay,
    "/v2/pay/request": request,
    "/v2/pay/deliver": deliver,
    "/v2/pay/confirm": confirm,
    "/v2/pay/dispute": dispute,
    "/v2/pay/claim": claim,
    "/v2/pay/decline": decline,
    "/v2/pay/refund": refund,
    "/v2/pay/resolve": resolve,
    "/v2/pay/split": split,
    "/v2/pay/withdraw": withdraw,
  };
}

const STATE_NAMES = ["unknown", "paid", "delivered", "claimable", "disputed", "closed"];
const stateName = (n: number): string => STATE_NAMES[n] ?? `in state ${n}`;

export const PAY_ROUTES: Record<string, KeyRoute> = createPayRoutes();
