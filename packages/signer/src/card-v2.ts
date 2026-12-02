import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { v2 } from "@liro/envelope";
import { recipientCardFields, recipientCardText } from "@qorechain/qoreseal";
import { type ChainState, readKeyState } from "./chain.js";
import { type Network, SignerError } from "./config.js";
import { equalBytes } from "./flow.js";
import type { Identity } from "./keys.js";
import { type KeysOptions } from "./keys-cmd.js";
import { decryptKeystore, encryptKeystore } from "./keystore/crypto.js";
import { decodeKeystoreData, encodeKeystoreData, zeroiseKeystoreData } from "./keystore/data.js";
import { defaultKeystorePath, readKeystoreFile, writeKeystoreFile } from "./keystore/file.js";
import { handleFromData } from "./keystore/handle.js";
import { ensureAboveWatermark, keyStatusReader, type WatermarkResult } from "./watermark.js";

/**
 * Card v2 (SPEC-KEYS §6): "this account's seal keys are these", signed by the account's ML-DSA key, so a gateway cannot
 * substitute keys. The wire form and its checks are the envelope's (`v2.signCardV2`, `v2.judgeCardV2`): this module
 * only gathers the facts, refuses to sign a card the chain would not confirm, and keeps the card sequence number.
 */
export const CARD_DEFAULT_DAYS = 7;
export const CARD_MAX_DAYS = 30;

export interface IssueCardV2Args {
  id: Identity;
  net: Network;
  state: Pick<ChainState, "pqc" | "kem">;
  seq: bigint;
  ttlDays?: number;
  displayName?: string;
  now?: Date;
}

export interface IssuedCardV2 {
  card: v2.CardV2;
  bytes: Uint8Array;
  hash: string;
}

const sha3 = (b: Uint8Array): Uint8Array =>
  new Uint8Array(createHash("sha3-256").update(b).digest());

export function issueCardV2(a: IssueCardV2Args): IssuedCardV2 {
  const { id, net, state } = a;
  if (!state.pqc.registered || !equalBytes(state.pqc.publicKey, id.pqc.publicKey)) {
    throw new SignerError(
      "PQC_KEY_MISMATCH",
      "the ML-DSA key registered on chain is not the one this keystore signs with: no card is signed for a key the chain does not know",
    );
  }
  if (!state.kem.registered) {
    throw new SignerError(
      "ORDER_NEEDS_KEM_KEY",
      `${id.address} has no KEM key on chain yet. Run register-kem first.`,
    );
  }
  if (!equalBytes(state.kem.publicKey, id.seal.mlkemPublicKey)) {
    throw new SignerError(
      "KEM_KEY_MISMATCH",
      "the KEM key registered on chain is not this keystore's active seal key (an interrupted rotation? run keys rotate-kem --fresh to resume)",
    );
  }
  if (state.kem.registeredHeight === undefined) {
    throw new SignerError(
      "NETWORK_UNAVAILABLE",
      "the chain did not report the height of the KEM registration: the card cannot be bound to it",
    );
  }
  // never guess the EVM chain id: a card carrying the wrong one is refused by every reader, and a mix-up between
  // networks (diana 9800, mainnet 9801) must fail here, not silently
  if (net.evmChainId === undefined) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `the ${net.profile ?? "selected"} network profile does not name its EVM chain id: no card is issued for a network that does not say which one it is`,
    );
  }
  const days = a.ttlDays ?? CARD_DEFAULT_DAYS;
  if (!Number.isInteger(days) || days < 1 || days > CARD_MAX_DAYS) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `--ttl-days must be a whole number from 1 to ${CARD_MAX_DAYS}`,
    );
  }
  const displayName = a.displayName ?? "";
  if (displayName !== "" && !v2.validDisplayName(displayName)) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "the display name must be at most 64 characters, NFC, with no control, format or bidi characters and no leading or trailing space",
    );
  }
  const issuedAt = BigInt(Math.floor((a.now ?? new Date()).getTime() / 1000));
  const cardText = recipientCardText(
    recipientCardFields({
      chainId: net.chainId,
      address: id.address,
      keys: id.seal,
      issuedAt: new Date(Number(issuedAt) * 1000),
    }),
  );
  const card = v2.signCardV2(id.pqc.secretKey, {
    account: id.address,
    chainId: net.chainId,
    evmChainId: net.evmChainId,
    cardText,
    kemKeyId: sha3(id.seal.mlkemPublicKey),
    kemRegisteredHeight: state.kem.registeredHeight,
    issuedAt,
    expiresAt: issuedAt + BigInt(days) * 86_400n,
    seq: a.seq,
    displayName,
  });
  // never hand out a card the verifier would refuse: judge it exactly as a reader would, at its own issue time
  const verdict = v2.judgeCardV2(card, {
    accountKeys: [id.pqc.publicKey],
    kem: {
      publicKey: state.kem.publicKey as Uint8Array,
      registeredHeight: state.kem.registeredHeight,
    },
    anchoredAt: issuedAt,
  });
  if (!verdict.ok)
    throw new SignerError("CARD_INVALID", `the card just built does not verify: ${verdict.reason}`);
  const bytes = v2.encodeCardV2(card);
  return { card, bytes, hash: Buffer.from(v2.cardV2Hash(bytes)).toString("hex") };
}

export interface KeysCardOptions extends KeysOptions {
  net: Network;
  ttlDays?: number;
  displayName?: string;
  out?: string;
  /** wait (up to five minutes) for a watermark that is a few seconds ahead instead of refusing */
  wait?: boolean;
  deps?: {
    readState?: (net: Network, address: string) => Promise<Pick<ChainState, "pqc" | "kem">>;
    now?: () => Date;
    /** reads cardsNotBefore; default: LiroKeyStatus at LIRO_KEY_STATUS_ADDRESS, or "not configured" */
    readWatermark?: () => Promise<bigint | null>;
    sleep?: (ms: number) => Promise<void>;
  };
}

/** `keys card`: issue a card v2 for the keystore's account, advancing the card sequence number. */
export async function keysCard(o: KeysCardOptions) {
  const path = o.path ?? defaultKeystorePath();
  const weak = o.allowWeakKdf ?? false;
  const file = readKeystoreFile(path, { allowWeakKdf: weak });
  const pass = await o.io.passphrase("Keystore passphrase: ");
  const plain = decryptKeystore(file, pass, { allowWeakKdf: weak });
  const data = decodeKeystoreData(plain);
  plain.fill(0);
  try {
    const state = await (o.deps?.readState ?? readKeyState)(o.net, data.address);
    const handle = await handleFromData(structuredCloneData(data), "keystore");
    let issued: IssuedCardV2;
    let wm: WatermarkResult;
    try {
      // a card is never issued below the watermark: it would be void on arrival
      const clock = o.deps?.now ?? (() => new Date());
      wm = await ensureAboveWatermark(
        o.wait ?? false,
        {
          read: o.deps?.readWatermark ?? keyStatusReader(o.net, handle.evmAddress),
          nowSeconds: () => Math.floor(clock().getTime() / 1000),
          sleep: o.deps?.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))),
        },
        o.net.profile !== "diana",
      );
      issued = issueCardV2({
        id: handle.identity(),
        net: o.net,
        state,
        seq: BigInt(data.counters.cardSeq + 1),
        ...(o.ttlDays !== undefined ? { ttlDays: o.ttlDays } : {}),
        ...(o.displayName !== undefined ? { displayName: o.displayName } : {}),
        ...(o.deps?.now ? { now: o.deps.now() } : {}),
      });
    } finally {
      handle.lock();
    }
    data.counters.cardSeq += 1; // a card is never issued twice under one seq: advance BEFORE the card leaves
    writeKeystoreFile(
      path,
      encryptKeystore(encodeKeystoreData(data), pass, file.network, file.address, {
        kdf: { alg: "argon2id", m: file.kdf.m, t: file.kdf.t, p: file.kdf.p },
        ...(weak ? { allowWeakKdf: true } : {}),
      }),
      { overwrite: true },
    );
    if (o.out) writeFileSync(o.out, issued.bytes, { flag: "wx", mode: 0o644 });
    return {
      address: data.address,
      seq: issued.card.seq.toString(),
      issuedAt: issued.card.issuedAt.toString(),
      expiresAt: issued.card.expiresAt.toString(),
      kemRegisteredHeight: issued.card.kemRegisteredHeight.toString(),
      displayName: issued.card.displayName,
      hash: issued.hash,
      card: Buffer.from(issued.bytes).toString("base64"),
      // readers void a card issued before the account's cardsNotBefore watermark: always present, so a script cannot
      // read "absent" as "ok"
      watermarkChecked: wm.checked,
      ...(wm.checked ? { cardsNotBefore: String(wm.watermark) } : {}),
      notes: wm.checked
        ? wm.waitedSeconds
          ? [`waited ${wm.waitedSeconds} seconds for the cards watermark to pass`]
          : []
        : [
            "the cards watermark (cardsNotBefore) was NOT checked (set LIRO_KEY_STATUS_ADDRESS to the deployed LiroKeyStatus): if it was raised since this card was issued, readers will refuse the card until you issue a newer one",
          ],
      ...(o.out ? { out: o.out } : {}),
    };
  } finally {
    zeroiseKeystoreData(data);
  }
}

function structuredCloneData(d: ReturnType<typeof decodeKeystoreData>) {
  return {
    ...d,
    mnemonic: new Uint8Array(d.mnemonic),
    sealGenerations: d.sealGenerations.map((g) => ({
      ...g,
      seed: g.seed ? new Uint8Array(g.seed) : null,
    })),
    mldsaGenerations: d.mldsaGenerations.map((g) => ({
      ...g,
      seed: g.seed ? new Uint8Array(g.seed) : null,
    })),
    counters: { ...d.counters },
    rotationCerts: [...(d.rotationCerts ?? [])],
    sendNetworks: [...d.sendNetworks],
  };
}
