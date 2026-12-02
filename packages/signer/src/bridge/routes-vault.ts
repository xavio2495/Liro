import { createHash } from "node:crypto";
import { sealKeysFromSeed } from "@qorechain/qoreseal";
import { SignerError } from "../config.js";
import { prepareDevice, shortFingerprint } from "../device.js";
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
  fields: ["vaultOrigin", "kemPublicKey", "devicePublicKey", "nonce"],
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
        ],
      });
      await ctx.ks.advanceCounter("cardSeq", Number(seq)); // saved BEFORE the signature leaves
      const card = prepared.sign();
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
