import { randomBytes } from "node:crypto";
import { v2 } from "@liro/envelope";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { mldsa87 } from "@qorechain/pqc";
import {
  isQoreSealError,
  open as qsOpen,
  seal as qsSeal,
  type SealKeyPair,
  type SealRecipient,
} from "@qorechain/qoreseal";
import { SignerError } from "./config.js";

/**
 * The access request of a paid offer (SPEC-PAYMENT §4.2, §4.4). The payer pays the escrow from any account, naming the member
 * only by a salted commitment; the request then tells the owner WHO to seal in, sealed to the owner's key so the relay that
 * carries it cannot read it:
 *
 *   reqCommit  = keccak256( "liro/pay/req" || offerId || cardHash(memberCard) || secret )        (stored in the order)
 *   memberSig  = ML-DSA-87 by the member account over memberSigMessage(chain, escrow, orderId, reqCommit)
 *   sealed     = QoreSeal hybrid anonymous seal to the owner's seal key of
 *                  W{ str("liro/pay/request/1"), fixed32 orderId, fixed32 secret, bytes memberCard, bytes memberSig }
 *                padded with zeros to ONE fixed length, so the size of a request says nothing about it
 *
 * The secret is what stops anyone who merely reads the public `OrderPaid` event from claiming somebody else's order: the
 * owner recomputes the commitment from the request and compares it with the order. The seal's purpose names the escrow and
 * the order, so a request cannot be moved to another order.
 */
export const PAY_REQUEST_LABEL = "liro/pay/request/1";
const REQ_DOMAIN = "liro/pay/req";
const SIG_DOMAIN = "liro/pay/member-sig/1";

/** The length every sealed request has (bytes): the relay accepts 1 to 32 KiB and the size must not tell requests apart. */
export const SEALED_REQUEST_BYTES = 16_384;
/** QoreSeal's hybrid anonymous overhead around the plaintext (measured by the tests, which fail if it moves). */
const SEAL_OVERHEAD = 1_720;
const PLAINTEXT_BYTES = SEALED_REQUEST_BYTES - SEAL_OVERHEAD;
const te = new TextEncoder();
const concat = (...p: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of p) {
    out.set(x, o);
    o += x.length;
  }
  return out;
};

const fixed = (b: Uint8Array, n: number, what: string): Uint8Array => {
  if (!(b instanceof Uint8Array) || b.length !== n)
    throw new SignerError("INVALID_ARGUMENT", `${what} must be ${n} bytes`);
  return b;
};
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

export function newSecret(): Uint8Array {
  return new Uint8Array(randomBytes(32));
}

export function reqCommit(
  offerId: Uint8Array,
  memberCardHash: Uint8Array,
  secret: Uint8Array,
): Uint8Array {
  return keccak_256(
    concat(
      te.encode(REQ_DOMAIN),
      fixed(offerId, 32, "offerId"),
      fixed(memberCardHash, 32, "memberCardHash"),
      fixed(secret, 32, "secret"),
    ),
  );
}

/** What the member account signs: this escrow on this chain, this order, this commitment. */
export function memberSigMessage(
  evmChainId: number,
  escrow: Uint8Array,
  orderId: Uint8Array,
  commit: Uint8Array,
): Uint8Array {
  return new v2.W()
    .str(SIG_DOMAIN)
    .u64(BigInt(evmChainId))
    .fixed(fixed(escrow, 20, "escrow"), 20, "escrow")
    .fixed(fixed(orderId, 32, "orderId"), 32, "orderId")
    .fixed(fixed(commit, 32, "commit"), 32, "commit")
    .done();
}

const purposeOf = (escrow: Uint8Array, orderId: Uint8Array): string =>
  `${PAY_REQUEST_LABEL}:${hex(escrow)}:${hex(orderId)}`;

export interface BuildRequest {
  /** the qorechain chain id string QoreSeal binds to (`qorechain-diana`) */
  chainId: string;
  evmChainId: number;
  escrow: Uint8Array;
  orderId: Uint8Array;
  secret: Uint8Array;
  memberCard: Uint8Array;
  /** ML-DSA-87 secret key of the MEMBER account */
  memberSecretKey: Uint8Array;
  owner: SealRecipient;
  /** the commitment stored in the order: the member signs it, and it is what the owner will recompute */
  commit: Uint8Array;
}

export function buildAccessRequest(b: BuildRequest): Uint8Array {
  const sig = mldsa87.sign(
    b.memberSecretKey,
    memberSigMessage(b.evmChainId, b.escrow, b.orderId, b.commit),
    { hedged: true },
  );
  const body = new v2.W()
    .str(PAY_REQUEST_LABEL)
    .fixed(fixed(b.orderId, 32, "orderId"), 32, "orderId")
    .fixed(fixed(b.secret, 32, "secret"), 32, "secret")
    .bytes(b.memberCard)
    .bytes(sig)
    .done();
  if (body.length + 4 > PLAINTEXT_BYTES)
    throw new SignerError("INVALID_ARGUMENT", "the member card is too large for an access request");
  const plain = new Uint8Array(PLAINTEXT_BYTES);
  plain.set(new v2.W().u32(body.length).done(), 0);
  plain.set(body, 4);
  try {
    return qsSeal({
      chainId: b.chainId,
      purpose: purposeOf(b.escrow, b.orderId),
      recipients: [b.owner],
      plaintext: plain,
      anonymous: true,
    });
  } finally {
    plain.fill(0);
    body.fill(0);
  }
}

export interface OpenedRequest {
  orderId: Uint8Array;
  secret: Uint8Array;
  memberCard: Uint8Array;
  memberSig: Uint8Array;
}

/** The owner's side: open a request that was sealed for this escrow and order. null = not for this key (or not for this order). */
export function openAccessRequest(i: {
  chainId: string;
  escrow: Uint8Array;
  orderId: Uint8Array;
  keys: SealKeyPair;
  sealed: Uint8Array;
}): OpenedRequest | null {
  let plain: Uint8Array;
  try {
    plain = qsOpen({
      chainId: i.chainId,
      purpose: purposeOf(i.escrow, i.orderId),
      envelope: i.sealed,
      keys: i.keys,
    });
  } catch (e) {
    if (isQoreSealError(e, "DECRYPTION_FAILED") || isQoreSealError(e, "NOT_A_RECIPIENT"))
      return null;
    throw e;
  }
  try {
    if (plain.length !== PLAINTEXT_BYTES) return null;
    const len = new DataView(plain.buffer, plain.byteOffset, 4).getUint32(0);
    if (len > PLAINTEXT_BYTES - 4) return null;
    // the padding is all zeros: anything else is not a request we built
    if (plain.subarray(4 + len).some((x) => x !== 0)) return null;
    const r = new v2.R(plain.subarray(4, 4 + len));
    if (r.str(64) !== PAY_REQUEST_LABEL) return null;
    const orderId = r.fixed(32);
    const secret = r.fixed(32);
    const memberCard = r.bytes(16_384);
    const memberSig = r.bytes(8_192);
    r.end();
    if (hex(orderId) !== hex(i.orderId)) return null;
    return { orderId, secret, memberCard, memberSig };
  } catch {
    return null;
  } finally {
    plain.fill(0);
  }
}

export type RequestVerdict =
  | { ok: true; card: v2.CardV2; cardHash: Uint8Array }
  | { ok: false; reason: string };

/**
 * The owner's checks of §4.2 that need only the request and the order: the commitment must be the order's (so the sender
 * knew the secret) and the member must have signed it. Whether the card is current on the chain (its KEM key, the watermark,
 * the member not already in the document) is judged by the caller, with a chain context.
 */
export function checkAccessRequest(
  r: OpenedRequest,
  o: {
    evmChainId: number;
    escrow: Uint8Array;
    offerId: Uint8Array;
    /** `order.reqCommit` read from the escrow */
    orderCommit: Uint8Array;
    /** the member account's registered ML-DSA key (from the chain, by the card's account) */
    memberPublicKey: (account: string) => Uint8Array | null;
  },
): RequestVerdict {
  let card: v2.CardV2;
  try {
    card = v2.decodeCardV2(r.memberCard);
  } catch {
    return { ok: false, reason: "the member card does not decode" };
  }
  const cardHash = v2.cardV2Hash(r.memberCard);
  const commit = reqCommit(o.offerId, cardHash, r.secret);
  if (hex(commit) !== hex(o.orderCommit))
    return { ok: false, reason: "the request does not match the order's commitment" };
  const pk = o.memberPublicKey(card.account);
  if (!pk) return { ok: false, reason: "the member account has no ML-DSA key on the chain" };
  const ok = (() => {
    try {
      return mldsa87.verify(
        pk,
        memberSigMessage(o.evmChainId, o.escrow, r.orderId, commit),
        r.memberSig,
      );
    } catch {
      return false;
    }
  })();
  return ok
    ? { ok: true, card, cardHash }
    : { ok: false, reason: "the member's signature does not verify" };
}
