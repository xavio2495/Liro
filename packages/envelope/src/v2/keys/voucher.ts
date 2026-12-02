// Sponsor vouchers (SPEC-ENVELOPE-V2 §7.6, SPEC-SERVICES §2.7/§4): a budget a room gives to uploads and anchors through a gas
// sponsor or a gateway, signed by the room's admin or one of its uploaders. A voucher is NOT stateless: `maxBytes` and
// `maxOps` need a server-side counter per `voucherId`, or a leaked voucher would be unlimited until it expires. This file is
// the format and the checks that need nothing but the issuer's key; the role (admin or uploader of THAT room) is read from
// the chain by whoever relies on it, and the counter is theirs.
import { mldsa87 } from "@qorechain/pqc";
import { domain } from "../../domains.js";
import { isCanonicalQorAddress } from "../../encoding.js";
import { concat, equalCt } from "../bytes.js";
import { R, W } from "../codec.js";
import { V2Error } from "../errors.js";
import { MLDSA87_PK, MLDSA87_SIG } from "./device.js";

/** The longest a voucher may live: a budget that never runs out is not a budget. */
export const MAX_VOUCHER_LIFETIME_SECONDS = 366n * 86_400n;
/** How far ahead of the checker's clock an issue time may be. */
export const MAX_VOUCHER_SKEW_SECONDS = 300n;

export interface VoucherBody {
  /** 16 random bytes: the key of the server-side counter. */
  voucherId: Uint8Array;
  roomId: Uint8Array;
  /** The `qor1…` account that signs: the room's admin or an uploader. */
  issuer: string;
  /** Bytes of upload the voucher pays for (at least 1). */
  maxBytes: bigint;
  /** Anchors (and other sponsored operations) it pays for (1 to 2^32 - 1). */
  maxOps: number;
  /** Unix seconds. */
  issuedAt: bigint;
  expiresAt: bigint;
}
export interface Voucher extends VoucherBody {
  signature: Uint8Array;
}

const bad = (m: string) => new V2Error("MALFORMED", m);
const prefix = () => new W().str(domain("VOUCHER")).done();
const U64 = 0xffff_ffff_ffff_ffffn;

export function validateVoucherBody(b: VoucherBody): void {
  if (b.voucherId.length !== 16) throw bad("a voucherId is 16 bytes");
  if (b.roomId.length !== 32) throw bad("a roomId is 32 bytes");
  if (!isCanonicalQorAddress(b.issuer)) throw bad("the issuer is not a canonical qor1 address");
  if (b.maxBytes < 1n || b.maxBytes > U64) throw bad("maxBytes is 1 to 2^64 - 1");
  if (!Number.isInteger(b.maxOps) || b.maxOps < 1 || b.maxOps > 0xffff_ffff)
    throw bad("maxOps is 1 to 2^32 - 1");
  if (b.issuedAt < 0n || b.expiresAt > U64) throw bad("a time is out of range");
  if (b.expiresAt <= b.issuedAt) throw bad("a voucher expires after it is issued");
  if (b.expiresAt - b.issuedAt > MAX_VOUCHER_LIFETIME_SECONDS)
    throw bad("a voucher lasts at most 366 days");
}

export function encodeVoucherBody(b: VoucherBody): Uint8Array {
  validateVoucherBody(b);
  return new W()
    .str(domain("TAG_VOUCHER"))
    .fixed(b.voucherId, 16, "voucherId")
    .fixed(b.roomId, 32, "roomId")
    .str(b.issuer)
    .u64(b.maxBytes)
    .u32(b.maxOps)
    .u64(b.issuedAt)
    .u64(b.expiresAt)
    .done();
}

/** Signs with the issuer's ML-DSA-87 account key, domain `liro/v2/voucher`. */
export function signVoucher(issuerSecretKey: Uint8Array, b: VoucherBody): Voucher {
  const bytes = encodeVoucherBody(b);
  return {
    ...b,
    signature: mldsa87.sign(issuerSecretKey, concat(prefix(), bytes), { hedged: true }),
  };
}

/** `Writer{ bytes(body), bytes(signature, 4627) }`: what is sent as the `voucher` field. */
export function encodeVoucher(v: Voucher): Uint8Array {
  if (v.signature.length !== MLDSA87_SIG) throw bad("a voucher signature is 4627 bytes");
  return new W().bytes(encodeVoucherBody(v)).bytes(v.signature).done();
}

export function decodeVoucher(bytes: Uint8Array): Voucher {
  const r = new R(bytes);
  const bodyBytes = r.bytes(1024);
  const signature = r.bytes(MLDSA87_SIG);
  r.end();
  const b = new R(bodyBytes);
  if (b.str(64) !== domain("TAG_VOUCHER")) throw bad("not a voucher");
  const v: Voucher = {
    voucherId: b.fixed(16),
    roomId: b.fixed(32),
    issuer: b.str(128),
    maxBytes: b.u64(),
    maxOps: b.u32(),
    issuedAt: b.u64(),
    expiresAt: b.u64(),
    signature,
  };
  b.end();
  validateVoucherBody(v);
  if (!equalCt(encodeVoucher(v), bytes))
    throw new V2Error("NON_CANONICAL", "the voucher is not in its canonical form");
  return v;
}

export function verifyVoucherSignature(issuerPublicKey: Uint8Array, v: Voucher): boolean {
  try {
    if (issuerPublicKey.length !== MLDSA87_PK) return false;
    return mldsa87.verify(issuerPublicKey, concat(prefix(), encodeVoucherBody(v)), v.signature);
  } catch {
    return false;
  }
}

export type VoucherRefusal =
  | "malformed"
  | "wrong_room"
  | "not_yet_valid"
  | "expired"
  | "signature_invalid";
export type VoucherVerdict = { ok: true; voucher: Voucher } | { ok: false; reason: VoucherRefusal };

/**
 * The checks that need only the issuer's key: canonical, for the room asked about, valid now, and signed by `issuerPublicKey`
 * (the key the chain has for `voucher.issuer`: the caller reads it). What it cannot check: that the issuer is the admin or an
 * uploader of the room NOW, and how much of the budget is left: both are the relying service's.
 */
export function verifyVoucher(i: {
  voucher: Uint8Array;
  issuerPublicKey: Uint8Array;
  roomId: Uint8Array;
  /** The checker's clock, Unix seconds. */
  now: bigint;
}): VoucherVerdict {
  let v: Voucher;
  try {
    v = decodeVoucher(i.voucher);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (!equalCt(v.roomId, i.roomId)) return { ok: false, reason: "wrong_room" };
  if (v.issuedAt > i.now + MAX_VOUCHER_SKEW_SECONDS) return { ok: false, reason: "not_yet_valid" };
  if (i.now > v.expiresAt) return { ok: false, reason: "expired" };
  if (!verifyVoucherSignature(i.issuerPublicKey, v))
    return { ok: false, reason: "signature_invalid" };
  return { ok: true, voucher: v };
}
