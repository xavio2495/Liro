import { createHash } from "node:crypto";
import { v2 } from "@liro/envelope";
import { sealKeysFromSeed } from "@qorechain/qoreseal";
import { SignerError } from "../config.js";
import { prepareDevice, prepareDeviceList, shortFingerprint } from "../device.js";
import { escapeControl } from "../redact.js";
import { wrapSeedForVault } from "../vault-wrap.js";
import { b64u } from "./crypto.js";
import { type KeyRoute, reqBytes, reqString } from "./routes.js";

/**
 * `vault/enrol` (SPEC-BRIDGE §6.9, SPEC-VAULT §4, SPEC-KEYS §8). The vault is a passkey-protected browser store that can OPEN
 * documents sealed to this account's current seal key but cannot sign as the account. The request carries the vault's own
 * keys (a static origin serves the same bytes to everyone, and a PRF-derived key exists only in one person's browser), the
 * origin must be one the person configured with --vault-origin, and the bridge wraps a decrypt-only copy of the active seal
 * seed to that key after the person says yes in the terminal. One signed device card (capability receipts, no chat key)
 * goes with it. The seed is read once, wrapped, wiped; the chain must hold exactly the key the seed expands to.
 */
export const VAULT_SEED_SECONDS = 7n * 86_400n;

const sha256 = (...parts: Uint8Array[]): Uint8Array => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};

export const vaultEnrol: KeyRoute = {
  fields: ["vaultOrigin", "kemPublicKey", "devicePublicKey", "nonce", "otherCards"],
  async run(ctx, b) {
    const vaultOrigin = reqString(b, "vaultOrigin", 200);
    if (!(ctx.vaultOrigins ?? []).includes(vaultOrigin)) {
      throw new SignerError(
        "VAULT_ORIGIN_NOT_ALLOWED",
        "this bridge was not started with that vault origin (--vault-origin)",
      );
    }
    const kemPublicKey = reqBytes(b, "kemPublicKey", 1568);
    const devicePublicKey = reqBytes(b, "devicePublicKey", 2592);
    const nonce = reqBytes(b, "nonce", 32);
    // the account's other current device cards, so the signed list names every device and not only this vault
    const otherRaw = b.otherCards ?? [];
    if (!Array.isArray(otherRaw) || otherRaw.length > 63) {
      throw new SignerError("BAD_PARAMS", "otherCards must be a list of at most 63 device cards");
    }
    let host: string;
    try {
      host = new URL(vaultOrigin).host;
    } catch {
      throw new SignerError("BAD_PARAMS", "vaultOrigin is not an origin");
    }

    // everything that can be refused is refused BEFORE the person is asked
    const exported = ctx.ks.handle.exportSealSeedForVault(); // NO_SEPARABLE_SEED for a legacy account
    const seed = exported.seed;
    try {
      const mine = sealKeysFromSeed(seed).mlkemPublicKey;
      const chain = await ctx.chain();
      const kem = await chain.reader.kemKeyOf?.(chain.keys.account20(ctx.id.address));
      if (!kem)
        throw new SignerError(
          "KEM_NOT_REGISTERED",
          "this account has no KEM key registered on the chain",
        );
      if (Buffer.compare(Buffer.from(kem.publicKey), Buffer.from(mine)) !== 0) {
        throw new SignerError(
          "KEM_MISMATCH",
          "the chain holds a different KEM key than this keystore's active one: nothing was enrolled",
        );
      }
      const sealKeyHash = new Uint8Array(Buffer.from(exported.kemKeyId, "hex"));
      const nowSec = BigInt(Math.floor(ctx.now().getTime() / 1000));
      const expiresAt = nowSec + VAULT_SEED_SECONDS;
      // the device id is the vault key's own: enrolling the same vault again names the same device
      const deviceId = sha256(te("liro/vault/device-id/1"), devicePublicKey).slice(0, 16);
      const seq = BigInt((await ctx.ks.counter("cardSeq")) + 1);
      const lastList = BigInt(await ctx.ks.counter("deviceListSeq"));
      const listSeq = lastList + 1n;
      // A receipt is accepted only through a card the account signed AND a device list the account signed that names it
      // (verifyReceipt), so enrolment signs both under this one confirmation. A device has ONE card on a list: this vault's
      // older card is replaced, and cards that have run out are dropped. The others are checked now, before anyone is asked.
      const nowT = BigInt(Math.floor(ctx.now().getTime() / 1000));
      const deviceIdHex = Buffer.from(deviceId).toString("hex");
      const decodeCard = (bytes: Uint8Array): v2.DeviceCard => {
        try {
          return v2.decodeDeviceCard(bytes);
        } catch {
          throw new SignerError("CARD_INVALID", "a card in otherCards does not decode");
        }
      };
      const others = otherRaw
        .map((c) => reqBytes({ card: c }, "card"))
        .filter((bytes) => {
          const c = decodeCard(bytes);
          return Buffer.from(c.deviceId).toString("hex") !== deviceIdHex && c.expiresAt >= nowT;
        });
      prepareDeviceList(ctx.id, { cards: others, seq: listSeq, lastSeq: lastList }, ctx.now());
      const otherLines = others.map((bytes) => {
        const c = decodeCard(bytes);
        const names = [
          c.caps & v2.CAPS.chat ? "chat" : "",
          c.caps & v2.CAPS.receipts ? "receipts" : "",
          c.caps & v2.CAPS.signManifest ? "SIGN DOCUMENTS AS YOU" : "",
        ].filter(Boolean);
        return `  also listed: ${Buffer.from(c.deviceId).toString("hex")}${c.displayName ? ` (${escapeControl(c.displayName)})` : ""}: ${names.join(", ")}`;
      });
      const prepared = prepareDevice(
        ctx.id,
        {
          deviceId,
          sigAlg: 0,
          mlsSigKey: new Uint8Array(0),
          receiptKey: devicePublicKey,
          capabilities: ["receipts"],
          expiresAt,
          displayName: `Vault ${host}`,
        },
        seq,
        ctx.now(),
      );
      const fingerprint = shortFingerprint(
        new Uint8Array(Buffer.concat([kemPublicKey, devicePublicKey])),
      );
      await ctx.confirm({
        title: "enrol a vault",
        lines: [
          `account       ${ctx.id.address}`,
          `vault at      ${escapeControl(vaultOrigin)}`,
          `vault key     ${fingerprint}  (the vault window shows the same)`,
          `generation    ${exported.kemKeyId.slice(0, 16)}`,
          `valid until   ${new Date(Number(expiresAt) * 1000).toISOString()}  (the vault deletes the seed at that time; it cannot be forced to)`,
          `this lets the vault at ${escapeControl(vaultOrigin)} open documents sealed to your current key on this device; it cannot sign as you; its compromise reads every document sealed to this key`,
          ...prepared.summary,
          `device list ${listSeq} (signed with it) names ${others.length + 1} device${others.length === 0 ? "" : "s"}: this vault${others.length ? " and" : ""}`,
          ...otherLines,
        ],
      });
      await ctx.ks.advanceCounter("cardSeq", Number(seq)); // both numbers are saved BEFORE any signature leaves
      await ctx.ks.advanceCounter("deviceListSeq", Number(listSeq));
      const card = prepared.sign();
      const list = prepareDeviceList(
        ctx.id,
        { cards: [...others, card.bytes], seq: listSeq, lastSeq: lastList },
        ctx.now(),
      ).sign();
      const wrapped = wrapSeedForVault(seed, {
        nonce,
        account: ctx.id.address,
        vaultOrigin,
        kemPublicKey,
        sealKeyHash,
      });
      return {
        wrappedSeed: b64u(wrapped),
        deviceCard: b64u(card.bytes),
        cardHash: card.hash,
        deviceList: b64u(list.bytes),
        listSeq: listSeq.toString(),
        sealKeyHash: Buffer.from(sealKeyHash).toString("hex"),
        expiresAt: expiresAt.toString(),
      };
    } finally {
      seed.fill(0); // the copy this route made
    }
  },
};

const te = (s: string): Uint8Array => new TextEncoder().encode(s);

export const VAULT_ROUTES: Record<string, KeyRoute> = {
  "/v2/vault/enrol": vaultEnrol,
};
