import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { KeyResolver } from "@liro/envelope";
import type { RecipientCard } from "@qorechain/qoreseal";
import { assertQorAddress, type FetchLike, readKeyState } from "./chain.js";
import { type Network, SignerError } from "./config.js";
import { redactShort } from "./redact.js";

/**
 * Recipient cards the sender has collected (each recipient issues theirs with `liro-signer card --out`).
 * Every `*.json` in the directory must be a card; one that is not is an error, never skipped, so a
 * bad file cannot quietly turn into "recipient has no card".
 */
export function loadCards(dir: string): Map<string, RecipientCard> {
  const cards = new Map<string, RecipientCard>();
  for (const name of readdirSync(dir).sort()) {
    if (!name.endsWith(".json")) continue;
    let card: RecipientCard;
    try {
      card = JSON.parse(readFileSync(join(dir, name), "utf8")) as RecipientCard;
    } catch (err) {
      throw new SignerError(
        "CARD_FILE_INVALID",
        `${name} is not valid JSON: ${redactShort(String(err), 200)}`,
      );
    }
    if (card?.version !== 1 || typeof card.address !== "string") {
      throw new SignerError("CARD_FILE_INVALID", `${name} is not a recipient card`);
    }
    assertQorAddress(card.address);
    if (cards.has(card.address)) {
      throw new SignerError(
        "CARD_FILE_INVALID",
        `two cards for ${card.address} (${name} is the second)`,
      );
    }
    cards.set(card.address, card);
  }
  return cards;
}

export interface RestResolverOptions {
  net: Network;
  /** Cards by qor1 address (see `loadCards`). A recipient without one resolves with no card. */
  cards?: ReadonlyMap<string, RecipientCard>;
  fetch?: FetchLike;
  /** Test seam: replaces the REST reads. */
  readKeys?: typeof readKeyState;
}

/**
 * Key resolver over the chain registry: ML-DSA-87 key from /qorechain/pqc/v1/account/{addr}, ML-KEM-1024
 * key from /qorechain/pqc/v1/kem/{addr}. Contract with @liro/envelope: a transport or HTTP error THROWS
 * (readKeyState never reports "not registered" for one); null means neither key is registered. An account
 * with only one of the two keys resolves with the other absent, and the envelope reports which.
 */
export function restResolver(opts: RestResolverOptions): KeyResolver {
  const read = opts.readKeys ?? readKeyState;
  return {
    async resolve(address) {
      assertQorAddress(address);
      const state = await read(opts.net, address, opts.fetch);
      if (!state.pqc.registered && !state.kem.registered) return null;
      const card = opts.cards?.get(address);
      return {
        address,
        ...(state.kem.registered && state.kem.publicKey
          ? { mlkemPublicKey: state.kem.publicKey }
          : {}),
        ...(state.pqc.registered && state.pqc.publicKey
          ? { mldsaPublicKey: state.pqc.publicKey }
          : {}),
        ...(card ? { card } : {}),
      };
    },
  };
}
