import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { mldsa87 } from "@qorechain/pqc";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { domain } from "../src/domains.js";
import { fromHex, toHex } from "../src/v2/bytes.js";
import { isV2Error } from "../src/v2/errors.js";
import { signReceipt } from "../src/v2/keys/receipt.js";
import {
  decodeVoucher,
  encodeVoucher,
  encodeVoucherBody,
  MAX_VOUCHER_LIFETIME_SECONDS,
  signVoucher,
  type VoucherBody,
  verifyVoucher,
  verifyVoucherSignature,
} from "../src/v2/keys/voucher.js";
import { rnd } from "./support/v2-fixtures.js";

const code = (f: () => unknown) => {
  try {
    f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const T0 = 1_800_000_000n;
const DAY = 86_400n;
const issuer = addressFromBytes(rnd(20)).bech32;
const kp = mldsa87.keygen();
const room = rnd(32);
const body = (over: Partial<VoucherBody> = {}): VoucherBody => ({
  voucherId: rnd(16),
  roomId: room,
  issuer,
  maxBytes: 2n << 30n,
  maxOps: 500,
  issuedAt: T0,
  expiresAt: T0 + 30n * DAY,
  ...over,
});

describe("the voucher body and signed bytes", () => {
  it("has the layout of SPEC-ENVELOPE-V2 §7.6", () => {
    const b = body({ maxOps: 0x01020304, issuedAt: 0x0a0b0c0d0e0f1011n });
    const bytes = encodeVoucherBody({ ...b, expiresAt: b.issuedAt + 10n });
    const tag = new TextEncoder().encode(domain("TAG_VOUCHER"));
    expect(domain("TAG_VOUCHER")).toBe("LIRO-VOUCHER/1");
    expect(domain("VOUCHER")).toBe("liro/v2/voucher");
    let o = 4 + tag.length;
    expect(toHex(bytes.subarray(0, 4))).toBe(toHex(new Uint8Array([0, 0, 0, tag.length])));
    expect(toHex(bytes.subarray(o, o + 16))).toBe(toHex(b.voucherId));
    o += 16;
    expect(toHex(bytes.subarray(o, o + 32))).toBe(toHex(b.roomId));
    o += 32;
    const il = new DataView(bytes.buffer, bytes.byteOffset + o, 4).getUint32(0);
    expect(il).toBe(b.issuer.length);
    o += 4 + il;
    expect(toHex(bytes.subarray(o, o + 8))).toBe("0000000080000000"); // maxBytes = 2 GiB
    expect(toHex(bytes.subarray(o + 8, o + 12))).toBe("01020304");
    expect(toHex(bytes.subarray(o + 12, o + 20))).toBe("0a0b0c0d0e0f1011");
  });

  it("round trips, and the signed form is bytes(body) bytes(signature 4627)", () => {
    const v = signVoucher(kp.secretKey, body());
    expect(v.signature.length).toBe(4627);
    const wire = encodeVoucher(v);
    const back = decodeVoucher(wire);
    expect(toHex(encodeVoucher(back))).toBe(toHex(wire));
    expect(back).toMatchObject({ issuer, maxOps: 500, maxBytes: 2n << 30n });
  });

  it("refuses what makes no sense: sizes, zero budgets, an issuer that is not a canonical address, times", () => {
    const refuse = (o: Partial<VoucherBody>) => code(() => encodeVoucherBody(body(o)));
    expect(refuse({ voucherId: rnd(15) })).toBe("MALFORMED");
    expect(refuse({ roomId: rnd(31) })).toBe("MALFORMED");
    expect(refuse({ issuer: "not-an-address" })).toBe("MALFORMED");
    expect(refuse({ issuer: issuer.toUpperCase() })).toBe("MALFORMED");
    expect(refuse({ maxBytes: 0n })).toBe("MALFORMED");
    expect(refuse({ maxBytes: 1n << 64n })).toBe("MALFORMED");
    expect(refuse({ maxOps: 0 })).toBe("MALFORMED");
    expect(refuse({ maxOps: 2 ** 32 })).toBe("MALFORMED");
    expect(refuse({ maxOps: 1.5 })).toBe("MALFORMED");
    expect(refuse({ expiresAt: T0 })).toBe("MALFORMED");
    expect(refuse({ expiresAt: T0 - 1n })).toBe("MALFORMED");
    expect(refuse({ issuedAt: -1n })).toBe("MALFORMED");
    expect(refuse({ expiresAt: T0 + MAX_VOUCHER_LIFETIME_SECONDS + 1n })).toBe("MALFORMED");
    expect(refuse({ expiresAt: T0 + MAX_VOUCHER_LIFETIME_SECONDS })).toBe("no error");
    expect(refuse({ maxBytes: (1n << 64n) - 1n, maxOps: 2 ** 32 - 1 })).toBe("no error");
  });

  it("decodes only the canonical form", () => {
    const wire = encodeVoucher(signVoucher(kp.secretKey, body()));
    expect(code(() => decodeVoucher(new Uint8Array([...wire, 0])))).not.toBe("no error");
    for (const cut of [1, 100, 4627])
      expect(code(() => decodeVoucher(wire.subarray(0, wire.length - cut)))).not.toBe("no error");
    expect(code(() => decodeVoucher(new Uint8Array(0)))).not.toBe("no error");
    const other = Uint8Array.from(wire);
    other[8] = (other[8] as number) ^ 1; // inside the tag
    expect(code(() => decodeVoucher(other))).toBe("MALFORMED");
  });
});

describe("signing and checking a voucher", () => {
  const v = signVoucher(kp.secretKey, body());
  const wire = encodeVoucher(v);
  const check = (over: Record<string, unknown> = {}) => {
    const r = verifyVoucher({
      voucher: wire,
      issuerPublicKey: kp.publicKey,
      roomId: room,
      now: T0 + DAY,
      ...over,
    } as Parameters<typeof verifyVoucher>[0]);
    return r.ok ? "ok" : r.reason;
  };

  it("accepts a voucher inside its life, for its room, under its issuer's key", () => {
    expect(check()).toBe("ok");
    expect(check({ now: T0 })).toBe("ok");
    expect(check({ now: T0 + 30n * DAY })).toBe("ok"); // the last second
  });

  it("refuses by name: another room, not yet valid, expired, another key, junk", () => {
    expect(check({ roomId: rnd(32) })).toBe("wrong_room");
    expect(check({ now: T0 - 301n })).toBe("not_yet_valid");
    expect(check({ now: T0 - 300n })).toBe("ok"); // within the skew
    expect(check({ now: T0 + 30n * DAY + 1n })).toBe("expired");
    expect(check({ issuerPublicKey: mldsa87.keygen().publicKey })).toBe("signature_invalid");
    expect(check({ issuerPublicKey: new Uint8Array(10) })).toBe("signature_invalid");
    expect(check({ voucher: new Uint8Array([1, 2, 3]) })).toBe("malformed");
  });

  it("every changed field breaks the signature", () => {
    for (const change of [
      { voucherId: rnd(16) },
      { roomId: rnd(32) },
      { issuer: addressFromBytes(rnd(20)).bech32 },
      { maxBytes: v.maxBytes + 1n },
      { maxOps: v.maxOps + 1 },
      { issuedAt: v.issuedAt + 1n },
      { expiresAt: v.expiresAt + 1n },
    ])
      expect(verifyVoucherSignature(kp.publicKey, { ...v, ...change })).toBe(false);
  });

  it("the signature is under its own domain: a receipt signature, or a bare signature, is not a voucher", () => {
    const bare = mldsa87.sign(kp.secretKey, encodeVoucherBody(v), { hedged: true });
    expect(verifyVoucherSignature(kp.publicKey, { ...v, signature: bare })).toBe(false);
    const asReceipt = signReceipt(kp.secretKey, {
      roomId: room,
      docId: rnd(32),
      contentId: rnd(16),
      kind: 1,
      ts: T0,
      deviceCardHash: rnd(32),
    });
    expect(verifyVoucherSignature(kp.publicKey, { ...v, signature: asReceipt.signature })).toBe(
      false,
    );
  });
});

describe("voucher.json (the Python twin)", () => {
  interface V {
    id: string;
    inputs: Record<string, any>;
    expected?: Record<string, any>;
    reject?: string;
  }
  const cases = (
    JSON.parse(
      readFileSync(join(import.meta.dirname, "vectors", "v2", "voucher.json"), "utf8"),
    ) as { cases: V[] }
  ).cases;
  const get = (id: string) => cases.find((c) => c.id === id) as V;
  const i = get("body").inputs;
  const base = (): VoucherBody => ({
    voucherId: fromHex(i.voucherId),
    roomId: fromHex(i.roomId),
    issuer: i.issuer,
    maxBytes: BigInt(i.maxBytes),
    maxOps: i.maxOps,
    issuedAt: BigInt(i.issuedAt),
    expiresAt: BigInt(i.expiresAt),
  });
  const stand = Uint8Array.from({ length: 4627 }, (_, k) => (k * 17 + 3) & 0xff);

  it("the body and the signed bytes match", () => {
    expect(toHex(encodeVoucherBody(base()))).toBe(get("body").expected?.body);
    const signed = encodeVoucher({ ...base(), signature: stand });
    expect(signed.length).toBe(get("signed").expected?.length);
    expect(createHash("sha256").update(signed).digest("hex")).toBe(get("signed").expected?.sha256);
    expect(toHex(signed.subarray(0, 40))).toBe(get("signed").expected?.head);
  });

  it("the limits match", () => {
    for (const c of cases.filter((x) => x.id.startsWith("limit-"))) {
      const o: Partial<VoucherBody> = {};
      for (const [k, v] of Object.entries(c.inputs))
        (o as Record<string, unknown>)[k] = k === "maxOps" ? v : BigInt(v);
      const got = code(() => encodeVoucherBody({ ...base(), ...o }));
      expect(got, c.id).toBe(c.reject ?? "no error");
    }
  });
});
