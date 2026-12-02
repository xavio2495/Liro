import { SignerError } from "../config.js";
import {
  type Capability,
  type CertifyDeviceRequest,
  prepareDevice,
  prepareDeviceList,
} from "../device.js";
import { b64u } from "./crypto.js";
import {
  type KeyRoute,
  optBytes,
  reqBigint,
  reqBytes,
  reqInt,
  reqString,
  reqStringList,
} from "./routes.js";

/**
 * `certify-device` and `sign-device-list` (SPEC-BRIDGE §6.7). Both are off-chain signatures by the account's ML-DSA key.
 * The terminal shows what the signer itself derived from the finished card or list (sign-manifest highlighted), and the
 * counter that makes the object unrepeatable is SAVED before the signature is returned.
 */
/** the most a list number may rise in one signing */
export const MAX_LIST_JUMP = 100n;

const CAPS = new Set<string>(["chat", "receipts", "sign-manifest"]);

export const certifyDevice: KeyRoute = {
  fields: [
    "deviceId",
    "sigAlg",
    "mlsSigKey",
    "receiptKey",
    "manifestKey",
    "capabilities",
    "expiresAt",
    "displayName",
  ],
  async run(ctx, b) {
    const sigAlg = reqInt(b, "sigAlg", 0, 2) as 0 | 1 | 2;
    const caps = reqStringList(b, "capabilities", 3);
    if (caps.some((c) => !CAPS.has(c))) throw new SignerError("BAD_PARAMS", "unknown capability");
    if (sigAlg === 0 && b.mlsSigKey !== undefined && b.mlsSigKey !== "") {
      throw new SignerError("BAD_PARAMS", "a device without a chat key sends no mlsSigKey");
    }
    const manifestKey = optBytes(b, "manifestKey", 2592);
    const req: CertifyDeviceRequest = {
      deviceId: reqBytes(b, "deviceId", 16),
      sigAlg,
      mlsSigKey:
        sigAlg === 0 ? new Uint8Array(0) : reqBytes(b, "mlsSigKey", sigAlg === 1 ? 32 : 2592),
      receiptKey: reqBytes(b, "receiptKey", 2592),
      ...(manifestKey ? { manifestKey } : {}),
      capabilities: caps as Capability[],
      ...(b.expiresAt !== undefined ? { expiresAt: reqBigint(b, "expiresAt") } : {}),
      ...(b.displayName !== undefined ? { displayName: reqString(b, "displayName", 64) } : {}),
    };
    // the card sequence number is chosen HERE (never by the page) and only the next one is ever used; the object is
    // built and shown before anything is signed
    const seq = BigInt((await ctx.ks.counter("cardSeq")) + 1);
    const prepared = prepareDevice(ctx.id, req, seq, ctx.now());
    await ctx.confirm({ title: "certify a device", lines: prepared.summary });
    await ctx.ks.advanceCounter("cardSeq", Number(seq)); // saved BEFORE the signature leaves
    const out = prepared.sign();
    return { card: b64u(out.bytes), hash: out.hash };
  },
};

export const signDeviceList: KeyRoute = {
  fields: ["seq", "cards", "validForSeconds"],
  async run(ctx, b) {
    const cards = b.cards;
    if (!Array.isArray(cards) || cards.length > 64) {
      throw new SignerError("BAD_PARAMS", "cards must be a list of at most 64 device cards");
    }
    // each card travels as base64url; the signer decodes and verifies every one itself
    const bytes = cards.map((c) => reqBytes({ card: c }, "card"));
    const last = BigInt(await ctx.ks.counter("deviceListSeq"));
    // the list number is the signer's to keep honest: the page may name it, but only a small step above the last. One yes
    // to a huge number would use the counter up for ever and no list could ever be signed again.
    const seq = b.seq === undefined ? last + 1n : reqBigint(b, "seq");
    if (seq > last + MAX_LIST_JUMP) {
      throw new SignerError(
        "BAD_PARAMS",
        `a list number is at most ${MAX_LIST_JUMP} above the last one (${last}); omit it to use ${last + 1n}`,
      );
    }
    const prepared = prepareDeviceList(
      ctx.id,
      {
        cards: bytes,
        seq,
        lastSeq: last,
        ...(b.validForSeconds !== undefined
          ? { validForSeconds: reqBigint(b, "validForSeconds") }
          : {}),
      },
      ctx.now(),
    );
    await ctx.confirm({ title: "sign a device list", lines: prepared.summary });
    if (seq > BigInt(Number.MAX_SAFE_INTEGER))
      throw new SignerError("BAD_PARAMS", "seq is too large");
    await ctx.ks.advanceCounter("deviceListSeq", Number(seq)); // saved BEFORE the signature leaves; never lowered
    const out = prepared.sign();
    return { list: b64u(out.bytes), seq: seq.toString() };
  },
};

export const DEVICE_ROUTES: Record<string, KeyRoute> = {
  "/v2/certify-device": certifyDevice,
  "/v2/sign-device-list": signDeviceList,
};
