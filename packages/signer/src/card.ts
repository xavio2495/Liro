import { CARD_AGE } from "@liro/envelope";
import {
  type RecipientCard,
  recipientCardText,
  signRecipientCard,
  verifyRecipientCard,
} from "@qorechain/qoreseal";
import { positiveNumber } from "./args.js";
import type { ChainState } from "./chain.js";
import { SignerError } from "./config.js";
import { equalBytes } from "./flow.js";
import type { Identity } from "./keys.js";

/** Cards carry no expiry of their own, only issuedAt, so Liro enforces a max age. */
export const DEFAULT_MAX_CARD_AGE_MS: number = CARD_AGE.defaultMs;
/** No card is trusted for longer than this, whatever the caller asks for. */
export const MAX_CARD_AGE_MS: number = CARD_AGE.maxMs;
const CLOCK_SKEW_MS = 5 * 60 * 1000;

/**
 * `--max-age-days <n>` for every command that checks a card's age (seal, verify-card, verify-envelope): a
 * positive number of days, at most 365, returned in milliseconds. One parser, one error text.
 */
export function parseMaxAgeDays(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const ms = positiveNumber("--max-age-days", value) * 86_400_000;
  if (ms > MAX_CARD_AGE_MS) {
    throw new SignerError("INVALID_ARGUMENT", "--max-age-days must be above 0 and at most 365");
  }
  return ms;
}

export function assertCardFresh(
  card: Pick<RecipientCard, "issuedAt">,
  opts: { maxAgeMs?: number; now?: Date } = {},
): void {
  const maxAge = opts.maxAgeMs ?? DEFAULT_MAX_CARD_AGE_MS;
  if (!Number.isFinite(maxAge) || maxAge <= 0 || maxAge > MAX_CARD_AGE_MS) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `max card age must be a finite number of ms, above 0 and at most 365 days, got ${maxAge}`,
    );
  }
  const now = (opts.now ?? new Date()).getTime();
  const issued = Date.parse(card.issuedAt);
  if (Number.isNaN(issued)) throw new SignerError("CARD_BAD_DATE", "card issuedAt is not a date");
  if (issued - now > CLOCK_SKEW_MS) {
    throw new SignerError("CARD_FROM_FUTURE", `card issuedAt ${card.issuedAt} is in the future`);
  }
  if (now - issued > maxAge) {
    throw new SignerError(
      "CARD_TOO_OLD",
      `card issued ${card.issuedAt} is older than ${Math.round(maxAge / 86_400_000)} days; ask the recipient to issue a new one`,
    );
  }
}

/**
 * Verify a card against the keys the account has on chain (the on-chain ML-KEM key must hash to
 * the card's mlkemKeySha3, and the card must be signed by the on-chain ML-DSA key) and enforce
 * the max age. Throws; returns the hybrid recipient on success.
 */
export function verifyCardAgainstChain(args: {
  card: RecipientCard;
  chainId: string;
  state: Pick<ChainState, "pqc" | "kem">;
  maxAgeMs?: number;
  now?: Date;
}) {
  const { card, chainId, state } = args;
  if (!state.pqc.registered || !state.pqc.publicKey) {
    throw new SignerError("CARD_NO_PQC_KEY", `${card.address} has no ML-DSA key on chain`);
  }
  if (!state.kem.registered || !state.kem.publicKey) {
    throw new SignerError("CARD_NO_KEM_KEY", `${card.address} has no KEM key on chain`);
  }
  assertCardFresh(card, { maxAgeMs: args.maxAgeMs, now: args.now });
  return verifyRecipientCard({
    card,
    chainId,
    address: card.address,
    pqPublicKey: state.pqc.publicKey,
    mlkemPublicKey: state.kem.publicKey,
  });
}

/**
 * Issue a signed recipient card. Refuses unless the account's on-chain keys are the ones derived
 * from this mnemonic, then verifies the card it just made the same way a sender will.
 */
export function issueCard(
  id: Identity,
  chainId: string,
  state: Pick<ChainState, "pqc" | "kem">,
  now: Date = new Date(),
): RecipientCard {
  if (!state.pqc.registered) {
    throw new SignerError("ORDER_NEEDS_PQC_KEY", `${id.address} has no ML-DSA key on chain yet`);
  }
  if (!equalBytes(state.pqc.publicKey, id.pqc.publicKey)) {
    throw new SignerError(
      "PQC_KEY_MISMATCH",
      "on-chain ML-DSA key is not the one from QORE_MNEMONIC",
    );
  }
  if (!state.kem.registered) {
    throw new SignerError(
      "ORDER_NEEDS_KEM_KEY",
      `${id.address} has no KEM key on chain yet. Run register-kem first; a card for an unregistered key would not verify.`,
    );
  }
  if (!equalBytes(state.kem.publicKey, id.seal.mlkemPublicKey)) {
    throw new SignerError("KEM_KEY_MISMATCH", "on-chain KEM key is not the one from QORE_MNEMONIC");
  }
  const card = signRecipientCard({
    chainId,
    address: id.address,
    keys: id.seal,
    classicalKey: id.classicalKey,
    pqKey: id.pqc,
    issuedAt: now,
  });
  verifyCardAgainstChain({ card, chainId, state, now });
  return card;
}

export { recipientCardText };
