// The payee's signature over a fetch or an ack of the relay's paid-access request mailbox (SPEC-SERVICES §3.5): "I, the
// account that is paid for these offers, ask for what is waiting in my box" or "I took these items, delete them". It is signed
// by the payee account's registered ML-DSA-87 key, so only the payee can read or empty its box. The relay is not trusted with
// content: it checks this signature and deletes; it never opens a request.
//
// One function builds the exact bytes that are signed (`payInboxMessage`); the signer and the relay both use it, so the domain
// string exists once.
import { sha256 } from "@noble/hashes/sha2.js";
import { mldsa87 } from "@qorechain/pqc";
import { domain } from "../../domains.js";
import { concat, equalCt } from "../bytes.js";
import { W } from "../codec.js";
import { V2Error } from "../errors.js";
import { MLDSA87_PK, MLDSA87_SIG } from "./device.js";

export const MAX_PAY_INBOX_SKEW_SECONDS = 300n;
export type PayInboxOp = "fetch" | "ack";
const OPS: Record<PayInboxOp, number> = { fetch: 1, ack: 2 };
const U64 = 0xffff_ffff_ffff_ffffn;
const bad = (m: string) => new V2Error("MALFORMED", m);

// an origin as a client dials it: scheme, lowercase host (or a bracketed IPv6 address), optional port; no path, no slash
const RELAY_ORIGIN =
  /^https?:\/\/(\[[0-9a-f:]+\]|[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*)(:[1-9][0-9]{0,4})?$/;

function relayOrigin(relay: string): string {
  if (typeof relay !== "string" || relay.length > 200 || !RELAY_ORIGIN.test(relay))
    throw bad(
      "the relay is named by its origin: http(s)://host[:port], lowercase, nothing after it",
    );
  return relay;
}

function payeeBytes(payee: Uint8Array | string): Uint8Array {
  if (typeof payee !== "string") {
    if (payee.length !== 20) throw bad("a payee is 20 bytes");
    return payee;
  }
  if (!/^0x[0-9a-f]{40}$/.test(payee)) throw bad("a payee is 0x and 40 lowercase hex characters");
  const out = new Uint8Array(20);
  for (let i = 0; i < 20; i++) out[i] = Number.parseInt(payee.slice(2 + 2 * i, 4 + 2 * i), 16);
  return out;
}

/** SHA-256 of one sealed request: the name an ack gives to the item it took (the relay and the daemon compute the same). */
export function payInboxItemHash(sealed: Uint8Array): Uint8Array {
  return sha256(sealed);
}

/** `extra` of a fetch: the page size (1 to 50) and whether the relay deletes what it returns. */
export function payInboxFetchExtra(limit: number, consume: boolean): Uint8Array {
  if (!Number.isInteger(limit) || limit < 1 || limit > 50) throw bad("a fetch limit is 1 to 50");
  return new Uint8Array([limit, consume ? 1 : 0]);
}

/** `extra` of an ack: SHA-256 of the item hashes (32 bytes each), sorted bytewise, so the order the daemon lists them in is free. */
export function payInboxAckExtra(itemHashes: Uint8Array[]): Uint8Array {
  if (itemHashes.length < 1 || itemHashes.length > 50) throw bad("an ack names 1 to 50 items");
  for (const h of itemHashes) if (h.length !== 32) throw bad("an item hash is 32 bytes");
  const sorted = [...itemHashes].sort((a, b) => {
    for (let i = 0; i < 32; i++) {
      const d = (a[i] as number) - (b[i] as number);
      if (d !== 0) return d;
    }
    return 0;
  });
  for (let i = 1; i < sorted.length; i++)
    if (equalCt(sorted[i - 1] as Uint8Array, sorted[i] as Uint8Array))
      throw bad("an ack names an item twice");
  return sha256(concat(...sorted));
}

/**
 * The exact bytes the payee signs: `Writer{ str(domain), str(tag), u8(op), u64(chainId), payee(20), str(relay), u64(ts),
 * nonce(16), bytes(extra) }`. `extra` is `payInboxFetchExtra(...)` for a fetch and `payInboxAckExtra(...)` for an ack.
 * `relay` is the origin of the relay the request is meant for, exactly as the client dials it: take it from your own
 * configuration, never from what a relay says about itself, or one relay could have you sign for another.
 */
export function payInboxMessage(
  op: PayInboxOp,
  chainId: bigint,
  payee: Uint8Array | string,
  ts: bigint,
  nonce: Uint8Array,
  extra: Uint8Array,
  relay: string,
): Uint8Array {
  if (!(op in OPS)) throw bad("an op is fetch or ack");
  if (chainId < 0n || chainId > U64 || ts < 0n || ts > U64) throw bad("a number is out of range");
  if (nonce.length !== 16) throw bad("a nonce is 16 bytes");
  if (extra.length < 1 || extra.length > 64) throw bad("extra is 1 to 64 bytes");
  const expectedExtra = op === "fetch" ? 2 : 32;
  if (extra.length !== expectedExtra) throw bad(`extra of a ${op} is ${expectedExtra} bytes`);
  return concat(
    new W().str(domain("PAY_INBOX")).done(),
    new W()
      .str(domain("TAG_PAY_INBOX"))
      .u8(OPS[op])
      .u64(chainId)
      .fixed(payeeBytes(payee), 20, "payee")
      .str(relayOrigin(relay))
      .u64(ts)
      .fixed(nonce, 16, "nonce")
      .bytes(extra)
      .done(),
  );
}

/** Signs with the payee account's ML-DSA-87 secret key over `payInboxMessage(...)`. */
export function signPayInboxRequest(
  accountSecretKey: Uint8Array,
  op: PayInboxOp,
  chainId: bigint,
  payee: Uint8Array | string,
  ts: bigint,
  nonce: Uint8Array,
  extra: Uint8Array,
  relay: string,
): Uint8Array {
  const message = payInboxMessage(op, chainId, payee, ts, nonce, extra, relay);
  return mldsa87.sign(accountSecretKey, message, { hedged: true });
}

export type PayInboxRefusal = "malformed" | "stale" | "signature_invalid";
export type PayInboxVerdict = { ok: true } | { ok: false; reason: PayInboxRefusal };

/**
 * Checks, in this order: the message builds (every field well formed), the timestamp is within 5 minutes of the checker's
 * clock either way, and the signature verifies under `accountPublicKey` (the key the chain registers for the payee: the caller
 * reads it). Refusing a repeated nonce is the caller's job (it keeps state).
 */
export function verifyPayInboxRequest(i: {
  op: PayInboxOp;
  chainId: bigint;
  payee: Uint8Array | string;
  ts: bigint;
  nonce: Uint8Array;
  extra: Uint8Array;
  /** The origin of the relay that is checking. */
  relay: string;
  signature: Uint8Array;
  accountPublicKey: Uint8Array;
  now: bigint;
}): PayInboxVerdict {
  let msg: Uint8Array;
  try {
    msg = payInboxMessage(i.op, i.chainId, i.payee, i.ts, i.nonce, i.extra, i.relay);
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (i.signature.length !== MLDSA87_SIG || i.accountPublicKey.length !== MLDSA87_PK)
    return { ok: false, reason: "malformed" };
  const skew = i.ts > i.now ? i.ts - i.now : i.now - i.ts;
  if (skew > MAX_PAY_INBOX_SKEW_SECONDS) return { ok: false, reason: "stale" };
  try {
    return mldsa87.verify(i.accountPublicKey, msg, i.signature)
      ? { ok: true }
      : { ok: false, reason: "signature_invalid" };
  } catch {
    return { ok: false, reason: "signature_invalid" };
  }
}
