// The rules a receipt must pass before anyone acts on it, shared by the gateway (before it mints a download) and the sponsor
// (before it batches). One module, so the two cannot drift. It judges the KEYS and the codec's verdict; what needs the
// caller's own state (the document on chain, the content, quotas, the newest device list held) stays with the caller.
//
// The card and the device list must be signed by a key the account had AT THE RECEIPT'S TIME: the registered key always
// counts; a key the account has since replaced counts only when the chain confirms the rotation and the card was issued and
// the receipt dated before it; and a key reported compromised never counts (with it anyone can date anything).
import { createHash } from "node:crypto";
import { v2 } from "@liro/envelope";
import type { RotationTime } from "./rotation-time.js";

/** A key the account has had, with the time its replacement is confirmed (null: the chain does not confirm it). */
export interface PeriodView {
  key: Uint8Array;
  retiredBy: v2.RotationCert | null;
  /** max(the certificate's own date, the block time of the rotation transaction); null when not confirmed. */
  rotatedAt: bigint | null;
}

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

/**
 * The key an account had that signed something, as of a time. The registered key always counts. A key the account has since
 * replaced counts only when the chain CONFIRMS the replacement (the transaction exists, succeeded, at the claimed height) and
 * both the time the thing was issued and the time it is judged at are before the later of the certificate's own date and
 * the confirmed block time; and never when the replacement reported the key as compromised.
 */
export function keyFor(
  periods: readonly PeriodView[],
  signedBy: (key: Uint8Array) => boolean,
  at: bigint,
  issuedAt: bigint,
): { key: Uint8Array } | { reason: string } {
  let reason = "card_signature";
  for (let i = periods.length - 1; i >= 0; i--) {
    const p = periods[i] as PeriodView;
    if (!signedBy(p.key)) continue;
    const c = p.retiredBy;
    if (c === null) return { key: p.key };
    if (c.reason === v2.ROTATION_REASON.compromised) {
      reason = "key_compromised";
      continue;
    }
    if (p.rotatedAt === null) {
      reason = "rotation_unconfirmed";
      continue;
    }
    if (at < p.rotatedAt && issuedAt < p.rotatedAt) return { key: p.key };
    reason = "key_retired";
  }
  return { reason };
}

export interface PeriodPorts {
  /** The account's registered key, or null. A read that fails throws. */
  accountKey(account: string): Promise<Uint8Array | null>;
  /** The chain's confirmed time of a rotation; without it no replaced key is believed. */
  rotationTime?: RotationTime;
}

/**
 * Every key an account has had, newest last: its registered key and the certificates that lead to it, each replacement with
 * the time the chain confirms for it. Null when the account has no registered key. Port failures propagate.
 */
export async function periodsFor(
  ports: PeriodPorts,
  account: string,
  certs: readonly v2.RotationCert[],
): Promise<PeriodView[] | null> {
  const current = await ports.accountKey(account);
  if (!current) return null;
  const chain = v2.keyPeriods(account, current, certs);
  // certificates that do not chain to the registered key are not believed: only the registered key counts then
  const base = chain.ok ? chain.periods : [{ key: current, retiredBy: null }];
  const out: PeriodView[] = [];
  for (const p of base) {
    let rotatedAt: bigint | null = null;
    if (p.retiredBy && ports.rotationTime) {
      const when = await ports.rotationTime(p.retiredBy);
      if (when !== null)
        rotatedAt = when > p.retiredBy.effectiveTime ? when : p.retiredBy.effectiveTime;
    }
    out.push({ key: p.key, retiredBy: p.retiredBy, rotatedAt });
  }
  return out;
}

/** What one request has already verified: each distinct card and list is checked once. */
export interface JudgeCache {
  /** Per card / per account: which of the account's keys (by a short id) verified its signature. */
  card: Map<string, Map<string, boolean>>;
  list: Map<string, Map<string, boolean>>;
  /** Cards whose first receipt passed the codec's whole check. */
  checked: Set<string>;
}
export const newJudgeCache = (): JudgeCache => ({
  card: new Map(),
  list: new Map(),
  checked: new Set(),
});

export interface JudgeInput {
  receipt: v2.Receipt;
  /** The signed receipt bytes. */
  bytes: Uint8Array;
  card: { bytes: Uint8Array; card: v2.DeviceCard };
  /** The account's device list the caller judges against (the newest it holds). */
  list: v2.DeviceList | undefined;
  periods: readonly PeriodView[];
  /** The caller's clock, Unix seconds. */
  now: bigint;
  cache: JudgeCache;
}

/** The reason a receipt is refused, or null. Cheap checks first; a junk receipt costs one signature check, not three. */
export function judgeKeys(i: JudgeInput): string | null {
  const { receipt, card, periods, now, cache } = i;
  // age first: it costs nothing
  if (receipt.ts + v2.MAX_RECEIPT_AGE_SECONDS < now) return "too_old";
  if (receipt.ts > now + v2.MAX_RECEIPT_FUTURE_SECONDS) return "in_the_future";
  const cardHash = hex(receipt.deviceCardHash);
  // Which of the account's keys signed the card or the list is checked once per request (it costs a signature check). WHEN
  // that key may be believed depends on the receipt, so it is judged for every receipt on its own.
  const signedBy =
    (memo: Map<string, boolean>, check: (k: Uint8Array) => boolean) => (k: Uint8Array) => {
      const id = createHash("sha256").update(k).digest("hex");
      let ok = memo.get(id);
      if (ok === undefined) {
        ok = check(k);
        memo.set(id, ok);
      }
      return ok;
    };
  const cardMemo = cache.card.get(cardHash) ?? new Map<string, boolean>();
  cache.card.set(cardHash, cardMemo);
  const cardKey = keyFor(
    periods,
    signedBy(cardMemo, (k) => v2.verifyDeviceCardSignature(k, card.card)),
    receipt.ts,
    card.card.issuedAt,
  );
  if ("reason" in cardKey) return cardKey.reason;
  const list = i.list;
  if (!list) return "list_required";
  if (list.account !== card.card.account) return "list_invalid";
  const listMemo = cache.list.get(card.card.account) ?? new Map<string, boolean>();
  cache.list.set(card.card.account, listMemo);
  const listKey = keyFor(
    periods,
    signedBy(listMemo, (k) => v2.verifyDeviceListSignature(k, list)),
    list.issuedAt,
    list.issuedAt,
  );
  if ("reason" in listKey)
    return listKey.reason === "card_signature" ? "list_invalid" : listKey.reason;
  if (!v2.deviceListCovers(list, receipt.ts, receipt.deviceCardHash)) return "not_listed";
  if (list.validUntil < now) return "list_expired";
  if (cache.checked.has(cardHash)) {
    // This card already passed the codec's whole check in this request: what is left per receipt is the card's validity at
    // its time and the receipt's own signature.
    if (!v2.deviceCardValidAt(card.card, receipt.ts)) return "card_not_valid_at_ts";
    if (!v2.verifyReceiptSignature(card.card.receiptKey, receipt)) return "signature_invalid";
    return null;
  }
  // the codec's own verdict for the first receipt of each card: age, capability, validity, both signatures
  const verdict = v2.verifyReceipt({
    receipt: i.bytes,
    card: card.bytes,
    accountPublicKey: cardKey.key,
    list,
    listPublicKey: listKey.key,
    now,
  });
  // a bad receipt signature is the last check: the card itself passed everything before it
  if (verdict.ok || verdict.reason === "signature_invalid") cache.checked.add(cardHash);
  return verdict.ok ? null : verdict.reason;
}
